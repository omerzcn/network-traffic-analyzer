import csv
import random

timestamps = [f"{random.randint(0,23):02d}.{random.randint(0,59):02d}" for _ in range(300)]

source_prefixes = ["192.168.1"] * 300
source_integers = [random.randint(1,40) for _ in range(300)]
source_ips = []
for i in range(300):
    source_ips.append(f"{source_prefixes[i]}.{source_integers[i]}")

destination_prefixes = ["10.0"] * 300
destination_integers = [f"{random.randint(1,4)}.{random.randint(0,10)}" for _ in range(300)]
destination_ips = []
for i in range(300):
    destination_ips.append(f"{destination_prefixes[i]}.{destination_integers[i]}")

list_protocols = ["TCP", "ICMP", "UDP", "HTTPS"] 
protocol = [f"{random.choice(list_protocols)}" for _ in range(300)]

byte_values = [f"{random.randrange(800, 1500, 100)}" for _ in range(300)]

list_status = ["OK", "DROPPED"]
weights_status = [80, 20]
status = [f"{random.choices(list_status, weights=weights_status, k=1)[0]}" for _ in range(300)]

csv_file_path = "traffic.csv"

with open(csv_file_path, mode="w", newline="") as file:
    writer = csv.writer(file)

    # header
    writer.writerow(["timestamp", "source_ip", "destination_ip", "protocol", "bytes", "status"])

    # rows
    for i in range(300):
        writer.writerow([timestamps[i], source_ips[i], destination_ips[i], protocol[i], byte_values[i], status[i]])

