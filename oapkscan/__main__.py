from .common import *  # noqa: F401,F403
from .util import *  # noqa: F401,F403
from .deps import *  # noqa: F401,F403
from .ui import *  # noqa: F401,F403
from .risk import *  # noqa: F401,F403
from .models import *  # noqa: F401,F403
from .apk import *  # noqa: F401,F403
from .ipa import *  # noqa: F401,F403
from .batch import *  # noqa: F401,F403
from .report import *  # noqa: F401,F403
from .vt import *  # noqa: F401,F403
from .analysis import *  # noqa: F401,F403
from .cli import *  # noqa: F401,F403
from .state import *  # noqa: F401,F403




if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(c(f"\n\n  [✔] Stopped by user. — {__website__}\n", C.YELLOW))
        sys.exit(0)
    except Exception as e:
        print(c(f"\n  [✘] Fatal error: {e}", C.RED))
        _log.debug(traceback.format_exc())
        sys.exit(1)
