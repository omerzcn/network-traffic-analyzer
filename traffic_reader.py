import csv
import ipaddress

def load_csv_data(datapath):
    try:
        with open(datapath, mode="r", newline="") as file:
            traffic_data = list(csv.DictReader(file))
        for i in range(len(traffic_data)):
            traffic_data[i]["bytes"] = int(traffic_data[i]["bytes"])
        return traffic_data
    except FileNotFoundError:
        return None

def total_bytes_and_flows(traffic_data) -> tuple[int, int, int]:
    total_bytes = sum(row["bytes"] for row in traffic_data)
    total_flows = len(traffic_data)
    average_bytes = int(total_bytes / total_flows)
    return total_bytes, total_flows, average_bytes
    
def unique_src_ips(traffic_data) -> list[str]:
    unique_source_ips = set()
    for row in traffic_data:
        source_ips = row["source_ip"]
        unique_source_ips.add(source_ips)

    sorted_version_source_ips = sorted(unique_source_ips, key=lambda ip_string: ipaddress.ip_address(ip_string))
    return sorted_version_source_ips

def unique_dst_ips(traffic_data) -> list[str]:
    unique_destination_ips = set()
    for row in traffic_data:
        dest_ips = row["destination_ip"]
        unique_destination_ips.add(dest_ips)

    sorted_version_dest_ips = sorted(unique_destination_ips, key=lambda ip_string: ipaddress.ip_address(ip_string))
    return sorted_version_dest_ips

def protocol_statistics(traffic_data) -> dict[str, int]:
    protocol_counts = {}
    for row in traffic_data:
        current_protocol = row["protocol"]
        if current_protocol in protocol_counts:
            protocol_counts[current_protocol] += 1
        else:
            protocol_counts[current_protocol] = 1
    return protocol_counts

def status_statistics(traffic_data) -> dict[str, int]:
    all_statuses = [row["status"] for row in traffic_data]
    status_ok = all_statuses.count("OK")
    status_dropped = all_statuses.count("DROPPED")
    return {
        "Successfull": status_ok,
        "Failed": status_dropped,
    }

def largest_flow(traffic_data) -> dict | None:
    largest_so_far = None
    for row in traffic_data:
        if largest_so_far is None or row["bytes"] > largest_so_far["bytes"]:
            largest_so_far = row
    return largest_so_far

def top_source_ip(traffic_data) -> list[tuple[str, int]]:
    source_ips = {}
    for row in traffic_data:
        current_ip = row["source_ip"]
        if current_ip in source_ips:
            source_ips[current_ip] += 1
        else:
            source_ips[current_ip] = 1

    top_source_ips = sorted(source_ips.items(), key=lambda item: item[1], reverse=True)
    return top_source_ips[:3]

def search_ip(traffic_data, search_value=None) -> list[dict] | None:
    search_rows = []
    if search_value is None:
        search_value = input("Please enter an IP Address:").strip()
    for row in traffic_data:
        if search_value in (row["source_ip"], row["destination_ip"]):
            search_rows.append(row)
    if len(search_rows) == 0:
        print("No flows found for this IP")
        return None
    return search_rows

def filter_protocol(traffic_data, filter_value=None) -> tuple[str, list[dict]]:
    search_protocol = []
    if filter_value is None:
        filter_value = input("Which Protocol would you like to filter(UDP, ICMP, TCP, HTTPS)").strip().upper()
    for row in traffic_data:
        if filter_value == row["protocol"]:
            search_protocol.append(row)
    return filter_value, search_protocol

def export_report(traffic_data):
    total_bytes, total_flows, average = total_bytes_and_flows(traffic_data)
    unique_source = unique_src_ips(traffic_data)
    unique_destination = unique_dst_ips(traffic_data)
    protocol = protocol_statistics(traffic_data)
    status = status_statistics(traffic_data)
    returned_largest_flow = largest_flow(traffic_data)
    top_ip = top_source_ip(traffic_data)
    
    with open("traffic_report.txt", "w", encoding="utf-8") as f:
        print("=" * 80, file=f)
        print("Network Traffic Report", file=f)
        print("=" * 80, file=f)

        print(f"The sum of all bytes: {total_bytes} bytes", file=f)
        print(f"The number of total flows: {total_flows}", file=f)
        print(f"Average of bytes: {average} bytes", file=f)

        print(f"\nUnique Source IP-Addresses:", unique_source, file=f)

        print(f"\nUnique Destination IP-Addresses:", unique_destination, file=f)

        print(f"\nProtocol Statistics:", protocol, file=f)

        print(f"\nPacket Status Info:", status, file=f)

        print(f"\nLargest Flow:", returned_largest_flow, file=f)
        print(f"Largest Flow Time:", returned_largest_flow["timestamp"], file=f)
        print(f"Largest Flow Status:", returned_largest_flow["status"], file=f)

        print(f"\nTop Source IPs:", top_ip, file=f)

    print("Written to file successfully.")

def traffic_menu():
    print("="*60)
    print("Network Traffic Analyzer")
    print("="*60)
    print("0. Display Menu")
    print("1. Total bytes and total number of flows")
    print("2. Show unique source IPs")
    print("3. Show unique destination IPs")
    print("4. Protocol Statistics")
    print("5. Status Statistics")
    print("6. Top Source IPs")
    print("7. Search IP")
    print("8. Filter by protocol")
    print("9. Show largest flow")
    print("10. Export report")
    print("11. Exit")

def select_menu(traffic_data):
    while True:
        response = input("\nPlease select an option, (Press 0 to see the menu)\n")
        if response == "0":
            traffic_menu()
        elif response == "1":
            total_bytes, total_flows, average = total_bytes_and_flows(traffic_data)
            print(f"The sum of all bytes: {total_bytes} bytes")
            print(f"The number of total flows: {total_flows}")
            print(f"Average of bytes: {average} bytes")
        elif response == "2":
            print(f"\nUnique Source IP-Addresses:", unique_src_ips(traffic_data))
        elif response == "3":
            print(f"\nUnique Destination IP-Addresses:", unique_dst_ips(traffic_data))
        elif response == "4":
            print(f"\nProtocol Statistics:", protocol_statistics(traffic_data))
        elif response == "5":
            print(f"\nPacket Status Info:", status_statistics(traffic_data))
        elif response == "6":
            print(f"\nTop Source IPs:", top_source_ip(traffic_data)) 
        elif response == "7":
            matched_flows = search_ip(traffic_data)
            if matched_flows is not None:
                print(f"\nMatched Flows:\n{'\n'.join(str(row) for row in matched_flows)}")
                print(f"Number of Matched Flows:", len(matched_flows))
        elif response == "8":
            while True:
                selected_protocol, filtered_flows = filter_protocol(traffic_data)
                if selected_protocol in ("UDP", "ICMP", "TCP", "HTTPS"):
                    break
                print("Invalid Protocol, please enter a valid protocol name!")                
            print(f"\nNumber of Filtered Flows for {selected_protocol}:", len(filtered_flows))
            print(f"Filtered Flows for {selected_protocol}:\n{'\n'.join(str(row) for row in filtered_flows)}")
        elif response == "9":
            returned_largest_flow = largest_flow(traffic_data)
            print(f"\nLargest Flow:", returned_largest_flow)
            print(f"Largest Flow Time:", returned_largest_flow["timestamp"])
            print(f"Largest Flow Status:", returned_largest_flow["status"])
        elif response == "10":
            export_report(traffic_data)
        elif response == "11":
            print("\nExiting...")
            return None  
        else:
            print("Please select an option from the menu")

def main():
    traffic_data = load_csv_data("traffic.csv")
    if traffic_data is None:
        print("Found no file, please check the file name!")
        return None
    elif len(traffic_data) == 0:
        print("File has no valid value!")
        return None
    traffic_menu()
    select_menu(traffic_data)
    #ip_backend = search_ip(traffic_data, "192.168.1.6")
    #print(ip_backend)
    #protocol_backend = filter_protocol(traffic_data, "tcp".strip().upper())
    #print(protocol_backend)

if __name__ == "__main__":
    main()
    







