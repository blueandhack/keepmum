import sys

if sys.argv[1:2] == ["replay"]:
    from .replay import main

    sys.exit(main(sys.argv[2:]))
if sys.argv[1:2] == ["framing"]:
    from .framing import main

    sys.exit(main(sys.argv[2:]))
if sys.argv[1:2] == ["transforms"]:
    from .transforms import main

    sys.exit(main(sys.argv[2:]))

from .run import main

sys.exit(main())
