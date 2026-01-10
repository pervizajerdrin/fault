import sys

from fault import archive
from fault.capture import collect


if __name__ == "__main__":
    archive.write(sys.argv[1], collect())
