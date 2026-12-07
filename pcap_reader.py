import os


def load_capture(input_path):
    """
    Read a pcap / pcapng file without asking the user anything.

    Returns a list of packets (empty list if the file cannot be read).
    """

    # Paths dragged into a Windows terminal often arrive wrapped in quotes
    input_path = input_path.strip().strip('"').strip("'")

    if not input_path:
        print("No file path was given.")
        return []

    if not os.path.isfile(input_path):
        print(f"File not found: {input_path}")
        return []

    try:
        from scapy.all import rdpcap

        packets = rdpcap(input_path)

    except Exception as e:
        print(f"An error occurred while reading the pcap file: {e}")
        return []

    if len(packets) == 0:
        print("No packets found in the pcap file.")
    else:
        print("Packets read successfully.")

    print(f"Total packets read: {len(packets)}")

    return packets


def clean_path(path):
    """Paths dragged into a terminal are often wrapped in quotes."""

    return path.strip().strip('"').strip("'")


class CaptureStream:
    """
    Read a capture one packet at a time instead of loading it all.

    Memory stays flat for large captures. A truncated or damaged file does
    not lose the packets before the damage: reading stops, `error` is set,
    and the analysis continues with what was read.
    """

    def __init__(self, path):

        self.path = clean_path(path)
        self.packets_read = 0
        self.error = None

    def problem(self):
        """Return a message if the file cannot be opened, else None."""

        if not self.path:
            return "No file path was given."

        if not os.path.isfile(self.path):
            return f"File not found: {self.path}"

        return None

    def __iter__(self):

        from scapy.utils import PcapReader

        # We open the file ourselves so it is always closed. If scapy
        # rejects a damaged file while opening it, it leaves its own handle
        # open, and on Windows that locks the file.
        try:
            handle = open(self.path, "rb")
        except OSError as e:
            self.error = f"{type(e).__name__}: {e}"
            return

        try:
            try:
                reader = PcapReader(handle)
            except Exception as e:  # noqa: BLE001 - scapy raises many types
                self.error = f"{type(e).__name__}: {e}"
                return

            try:
                for packet in reader:
                    self.packets_read += 1
                    yield packet

            except Exception as e:  # noqa: BLE001 - truncated / damaged file
                self.error = f"{type(e).__name__}: {e}"

            finally:
                reader.close()

        finally:
            handle.close()


def read_capture():
    """Interactive version: asks the user for the pcap path."""

    input_path = input("Enter the path to the pcap file: ")

    packets = load_capture(input_path)

    return packets, input_path.strip().strip('"').strip("'")


if __name__ == "__main__":
    packets, input_path = read_capture()
