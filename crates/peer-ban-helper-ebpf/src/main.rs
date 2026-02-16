//! `peer-ban-helper`: the standalone eBPF userspace program.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use peer_ban_helper_ebpf::{ArgsCache, ArgsTarget, Filter, FilterArgs, XdpAttachFlags};

#[derive(Debug)]
#[derive(Parser)]
struct Args {
    #[clap(short, long, value_delimiter = ',')]
    /// The network interface to attach the XDP program to.
    ///
    /// Generally, you should specify all interfaces that your BitTorrent
    /// traffic goes through.
    interface: Vec<String>,

    #[clap(long, default_value_t = false)]
    /// Whether to perform a fresh startup by removing existing pinned maps.
    fresh: bool,

    #[clap(long, default_value_t = log::Level::Info)]
    /// The log level for BPF program to emit logs.
    logging: log::Level,

    #[clap(flatten)]
    target: ArgsTarget,

    #[clap(flatten)]
    cache: ArgsCache,

    #[clap(long, default_value_t = false)]
    /// By default, we use XDP native mode, which is more performant but less
    /// compatible. Set this flag to true to use XDP generic mode (or if you
    /// like, SKB mode), which is more compatible but less performant.
    use_xdp_generic_mode: bool,
}

fn main() -> Result<()> {
    // fastrace::set_reporter(
    //     fastrace::collector::ConsoleReporter,
    //     fastrace::collector::Config::default(),
    // );

    let args = Args::parse();

    let termination = {
        let termination = Arc::new(AtomicBool::new(false));

        signal_hook::flag::register(signal_hook::consts::SIGINT, termination.clone())?;
        signal_hook::flag::register(signal_hook::consts::SIGTERM, termination.clone())?;

        termination
    };

    {
        logforth::core::builder()
            .dispatch(|d| {
                d.append(
                    logforth::append::Stdout::default()
                        .with_layout(logforth::layout::TextLayout::default()),
                )
            })
            .dispatch(|d| d.append(logforth::append::FastraceEvent::default()))
            .apply();

        logforth::bridge::log::setup();
    }

    {
        let root = fastrace::Span::root("main", fastrace::collector::SpanContext::random());

        let _guard = root.set_local_parent();

        log::info!("Loading XDP program...");

        let _filter = Filter::attach(
            args.interface,
            FilterArgs {
                fresh: args.fresh,
                logging: args.logging,
                target: args.target,
                cache: args.cache,
                xdp_flags: if args.use_xdp_generic_mode {
                    XdpAttachFlags::SKB_MODE | XdpAttachFlags::REPLACE
                } else {
                    XdpAttachFlags::DRV_MODE | XdpAttachFlags::REPLACE
                },
                ..Default::default()
            },
        )?;

        log::info!("XDP program is successfully loaded. Press Ctrl+C to exit...");

        while !termination.load(Ordering::Relaxed) {
            thread::yield_now();
            thread::sleep(Duration::from_millis(500));
        }

        log::info!("Received termination signal, exiting...");
    }

    fastrace::flush();

    Ok(())
}
