"""Read the disposable guest's verdict after vmspawn has stopped."""
import os
import stat
import sys

PASS = b"STAGE2-GATE-PASS\n"


def passed(directory, exit_code):
    if exit_code != 0:
        return False
    # The guest controls the contents of the share. Never follow links or
    # open a guest-supplied device. Pin the inode before opening it for I/O.
    fd = os.open(os.path.join(directory, "result.txt"), os.O_PATH | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != len(PASS):
            return False
        with open(f"/proc/self/fd/{fd}", "rb") as verdict:
            return verdict.read(len(PASS) + 1) == PASS
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        success = passed(sys.argv[1], int(sys.argv[2]))
    except (OSError, ValueError, IndexError):
        success = False
    sys.exit(0 if success else 1)
