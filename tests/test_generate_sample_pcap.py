import unittest

from packet_capture.generate_sample_pcap import build_sample_packets


class GenerateSamplePcapTests(unittest.TestCase):
    def test_build_sample_packets_writes_255_packets(self):
        packets = build_sample_packets()
        self.assertEqual(len(packets), 255)


if __name__ == "__main__":
    unittest.main()
