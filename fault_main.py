import sys

from fault import archive, redact
from fault.capture import DNS_DEFAULT, TCP_DEFAULT, collect


if __name__ == "__main__":
    capture = collect(DNS_DEFAULT, TCP_DEFAULT)
    archive.write(sys.argv[1], redact.redact(capture, redact.load_key()))
