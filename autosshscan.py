#!/usr/bin/env python

import os
import subprocess
import argparse
from concurrent.futures import ThreadPoolExecutor
from libnmap.parser import NmapParser
import shutil
import tempfile
from threading import Lock

write_lock = Lock()
COLORS = {"blue": "\033[1;34m", "green": "\033[1;32m", "red": "\033[1;31m", "yellow": "\033[1;33m", "reset": "\033[0m"}
SYMBOLS = {"plus": f"{COLORS['blue']}[{COLORS['reset']}{COLORS['green']}+{COLORS['reset']}{COLORS['blue']}]",
           "cross": f"{COLORS['blue']}[{COLORS['reset']}{COLORS['red']}x{COLORS['reset']}{COLORS['blue']}]",
           "star": f"{COLORS['blue']}[*]{COLORS['reset']}",
           "warn": f"{COLORS['blue']}[{COLORS['reset']}{COLORS['yellow']}!{COLORS['reset']}{COLORS['blue']}]"}
weak_configs = {"weak_ciphers.txt": "Detected the following weak ciphers:",
                "weak_kex.txt": "Detected the following weak KEX algorithms:",
                "weak_hostkeys.txt": "Detected the following weak HostKey algorithms:",
                "weak_macs.txt": "Detected the following weak MACs:"}


def banner():
    print(f"""{COLORS['yellow']}
              _                _                         
   __ _ _   _| |_ ___  ___ ___| |__  ___  ___ __ _ _ __  
  / _` | | | | __/ _ \/ __/ __| '_ \/ __|/ __/ _` | '_ \ 
 | (_| | |_| | || (_) \__ \__ \ | | \__ \ (_| (_| | | | |
  \__,_|\__,_|\__\___/|___/___/_| |_|___/\___\__,_|_| |_|

    @BeeSec
    Helping you Bee Secure

    usage: auto-sshscan.py -i [nmap-ouput.xml] -o [output-directory] -t [num-threads]{COLORS['reset']}""")


def perform_ssh_scan(ip, port, sshscan_folder):
    try:
        sshscan_script = next((path for path in
                               ["/opt/SSHScan/sshscan.py", "/usr/local/bin/sshscan.py", "/usr/bin/sshscan.py",
                                "sshscan.py", f"{os.getcwd()}/sshscan.py"] if os.path.isfile(path)), None)
        if not sshscan_script:
            print(f"{SYMBOLS['warn']} sshscan.py not found. Cloning from the repository...")
            sshscan_script = clone_sshscan_repository()
        cmd = ["python3", sshscan_script, "-t", ip, ":", str(port)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        output_filepath = os.path.join(sshscan_folder, f"sshscan-{ip}-{port}.txt")
        with open(output_filepath, 'w') as output_file:
            output_file.write(result.stdout)
        print(f"{SYMBOLS['plus']} SSHScan successful for {ip}:{port}")
        return result.stdout
    except Exception as e:
        print(f"{SYMBOLS['cross']} Error performing ssh_scan for {ip}:{port}: {e}")
        return None


def clone_sshscan_repository():
    temp_dir = tempfile.mkdtemp()
    try:
        if not "config.yml" in os.listdir(os.getcwd()):
            subprocess.run(
                ["curl", "-L", "https://raw.githubusercontent.com/evict/SSHScan/master/config.yml", "-o", "config.yml"],
                capture_output=True, text=True)
        subprocess.run(["git", "clone", "https://github.com/evict/SSHScan.git", temp_dir], check=True)
        sshscan_script = os.path.join(temp_dir, "sshscan.py")
        destination_path = "/opt/SSHScan/sshscan.py"
        os.makedirs(destination_path, exist_ok=True)
        shutil.move(sshscan_script, destination_path)
        print(f"{SYMBOLS['plus']} Successfully cloned SSHScan repository to {destination_path}")
        return destination_path
    except (Exception, PermissionError) as e:
        if isinstance(e, PermissionError):
            print(
                f"{SYMBOLS['cross']} You currently do not have permission to store autosshscan in {destination_path}. \nNow storing autossh in the current directory: {os.getcwd()}.")
            shutil.move(sshscan_script, os.getcwd())
            return f'{os.getcwd()}/sshscan.py'
        else:
            print(f"{SYMBOLS['cross']} Something went wrong cloning! {e}")
            return None
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def check_weak_components(ssh_scan_output, identifier):
    start_index = ssh_scan_output.lower().find(identifier.lower())
    if start_index != -1:
        start_index += len(identifier)
        end_index = ssh_scan_output.lower().find("\n", start_index)
        weak_components_text = ssh_scan_output[start_index:end_index].strip()
        return [comp.strip() for comp in weak_components_text.split(
            ",")] if identifier == "Detected the following weak HostKey algorithms:" else [comp.strip() for comp in
                                                                                           weak_components_text.split(
                                                                                               "\n")]
    return []


def save_weak_component(ip, port, components, filename, sshscan_folder):
    if components:
        file_path = os.path.join(sshscan_folder, filename)
        with write_lock:
            try:
                with open(file_path, 'a') as file:
                    for comp in components:
                        file.write(f"{ip}:{port}\n")
            except Exception as e:
                print(f"DEBUG: Error saving components for {ip}:{port}: {e}")


def parse_args():
    parser = argparse.ArgumentParser(description="Auto-sslscan - SSL scanning for open ports in Nmap XML report.")
    parser.add_argument("-i", "--input", dest="nmapxml", required=True, help="Path to the Nmap XML output file")
    parser.add_argument("-o", "--output", dest="output_directory", required=True, help="Path to the output directory")
    parser.add_argument("-t", "--threads", dest="num_threads", type=int, default=10,
                        help="Number of threads for parallel execution")
    return parser.parse_args()


def main():
    banner()
    args = parse_args()
    nmapxml, output_directory, num_threads = args.nmapxml, args.output_directory, args.num_threads
    sshscan_folder = os.path.join(output_directory, "sshscan")
    os.makedirs(sshscan_folder, exist_ok=True)
    for filename in weak_configs.keys():
        file_path = os.path.join(sshscan_folder, filename)
        if not os.path.exists(file_path):
            with open(file_path, 'w'):
                pass
    total_services = sum(1 for host in NmapParser.parse_fromfile(nmapxml).hosts for s in host.services if
                         s.open() and "ssh" in s.service.lower())
    print(f"{SYMBOLS['star']} Performing SSH Scanning against {total_services} services...\n")
    component_counts = {filename: 0 for filename in weak_configs}
    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = []
        for host in NmapParser.parse_fromfile(nmapxml).hosts:
            ip = host.address
            ssh_ports = {s.port for s in host.services if s.open() and "ssh" in s.service.lower()}
            for ssh_port in ssh_ports:
                print(f"{SYMBOLS['star']} Performing sshscan on {ip}:{ssh_port}")
                future = executor.submit(perform_ssh_scan, ip, ssh_port, sshscan_folder)
                futures.append((ip, ssh_port, future))
        for ip, port, future in futures:
            try:
                ssh_scan_output = future.result()
                if ssh_scan_output:
                    for filename, identifier in weak_configs.items():
                        components = check_weak_components(ssh_scan_output, identifier)
                        save_weak_component(ip, port, components, filename, sshscan_folder)
                        component_counts[filename] += len(components)
            except Exception as e:
                print(f"{SYMBOLS['cross']} Error performing sshscan for {ip}:{port}: {e}")
    print("\nSummary:")
    for filename, identifier in weak_configs.items():
        print(f"{SYMBOLS['star']} {identifier} {component_counts[filename]} Hosts")
    print(f"\n{SYMBOLS['star']} Program has finished.")


if __name__ == "__main__":
    main()