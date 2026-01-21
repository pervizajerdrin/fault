import sys

from fault import archive, redact
from fault.capture import collect


if __name__ == "__main__":
    archive.write(sys.argv[1], redact.redact(collect(), redact.load_key()))
