import os
import signal
from pathlib import Path

from p4net.cli import P4NetShell

from .runtime import LearningSwitchRuntime, configure_namespace_processes


ROOT = Path(__file__).resolve().parents[1]
EXIT_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def main():
    if os.geteuid() != 0:
        raise SystemExit("P4Net runtime requires root privileges")

    runtime = LearningSwitchRuntime(ROOT)
    starting = True
    interrupted = False

    def terminate(_signal_number, _frame):
        nonlocal interrupted
        # Finish registering both processes before stopping either one.
        if starting:
            interrupted = True
            return
        raise SystemExit(0)

    failure = None
    previous = {sig: signal.signal(sig, terminate) for sig in EXIT_SIGNALS}
    try:
        runtime.start(enable_links=False)
        starting = False
        signal.signal(signal.SIGINT, previous[signal.SIGINT])
        if interrupted:
            return
        runtime.enable_links()
        P4NetShell(
            runtime.network, history_file=runtime.runtime_dir / "history"
        ).run()
    except KeyboardInterrupt:
        pass
    except Exception as error:
        failure = error
        raise
    finally:
        for signum in previous:
            signal.signal(signum, signal.SIG_IGN)
        try:
            runtime.stop()
        except Exception as stop_error:
            if failure is None:
                raise
            failure.add_note(f"During final shutdown: {stop_error}")
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)


if __name__ == "__main__":
    configure_namespace_processes()
    main()
