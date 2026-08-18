#!/bin/bash
# DPI Engine throughput benchmark: single-threaded vs multi-threaded
# Usage: ./benchmark.sh
set -e

echo "Building..."
g++ -std=c++17 -O2 -I include -o dpi_simple \
    src/main_working.cpp src/pcap_reader.cpp src/packet_parser.cpp \
    src/sni_extractor.cpp src/types.cpp

g++ -std=c++17 -pthread -O2 -I include -o dpi_engine \
    src/dpi_mt.cpp src/pcap_reader.cpp src/packet_parser.cpp \
    src/sni_extractor.cpp src/types.cpp

echo "Generating 200k-packet test capture..."
python3 gen_bench_pcap.py 200000 bench.pcap

echo ""
echo "=== Single-threaded (3 runs) ==="
for i in 1 2 3; do
  /usr/bin/time -f "  run $i: %e sec" ./dpi_simple bench.pcap out_single.pcap > /dev/null 2>> /tmp/single_times.txt
done
cat /tmp/single_times.txt

echo ""
echo "=== Multi-threaded, lbs=4 fps=4 (3 runs) ==="
for i in 1 2 3; do
  /usr/bin/time -f "  run $i: %e sec" ./dpi_engine bench.pcap out_mt.pcap --lbs 4 --fps 4 > /dev/null 2>> /tmp/mt_times.txt
done
cat /tmp/mt_times.txt

echo ""
echo "nproc (cores available): $(nproc)"
echo "Report the average of each and I'll compute the real speedup ratio for your resume bullet."
