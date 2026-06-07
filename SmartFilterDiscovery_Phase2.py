import threading
from concurrent.futures import ThreadPoolExecutor

# Global network configuration pools
TOP_K_PORTS = [80, 443, 22, 21, 53]
FULL_PORTS = [20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 8080]

class OptimizedSmartScanner:
    def __init__(self, network, top_k=TOP_K_PORTS, full_ports=FULL_PORTS, threads=4):
        self.network = network
        self.top_k = top_k
        self.full_ports = full_ports
        self.num_threads = threads
        self.total_operations = 0
        self.op_lock = threading.Lock()

    def increment_ops(self, count=1):
        with self.op_lock:
            self.total_operations += count

    def traditional_scan(self):
        """Standard baseline brute-force scanning execution."""
        scans = 0
        active_found = []
        for host in self.network:
            for port in self.full_ports:
                scans += 1
                if port in self.network[host]:
                    if host not in active_found:
                        active_found.append(host)
        return scans, active_found

    def _probe_single_host_stage1(self, host):
        """Stage 1: Optimized probing with short-circuit verification."""
        for port in self.top_k:
            self.increment_ops(1)
            if port in self.network[host]:
                return host, True, port  # Found an open port, stop checking this host
        return host, False, None

    def executed_optimized_scan(self, gate_threshold=0.80):
        self.total_operations = 0
        hosts = list(self.network.keys())
        total_hosts_count = len(hosts)
        
        active_hosts = {}  # Format: {host: discovered_port}
        sample_boundary = max(5, int(total_hosts_count * 0.15))
        
        # 1. Threaded Stage 1 Processing with Sampling Gate
        stage1_hosts = hosts[:sample_boundary]
        with ThreadPoolExecutor(max_workers=self.num_threads) as executor:
            results = executor.map(self._probe_single_host_stage1, stage1_hosts)
            for host, is_active, open_port in results:
                if is_active:
                    active_hosts[host] = open_port

        # Evaluate Adaptive Threshold Gate
        sample_active_ratio = len(active_hosts) / sample_boundary if sample_boundary > 0 else 0
        remaining_hosts = hosts[sample_boundary:]
        
        if sample_active_ratio >= gate_threshold:
            # Saturated Network: Bypass filtering to eliminate overhead
            for host in remaining_hosts:
                active_flag = False
                for port in self.full_ports:
                    self.increment_ops(1)
                    if port in self.network[host]:
                        active_flag = True
                if active_flag:
                    active_hosts[host] = None
        else:
            # Sparse Network: Continue with Parallel Filtering
            with ThreadPoolExecutor(max_workers=self.num_threads) as executor:
                results = executor.map(self._probe_single_host_stage1, remaining_hosts)
                for host, is_active, open_port in results:
                    if is_active:
                        active_hosts[host] = open_port

        # 2. Stage 2: Deep Scan Pool with Duplicate Exclusion
        for host in list(active_hosts.keys()):
            already_scanned_port = active_hosts[host]
            for port in self.full_ports:
                if port == already_scanned_port:
                    continue  # Skip duplicate port optimization
                self.increment_ops(1)
                
        return self.total_operations, list(active_hosts.keys())

def calculate_improvement(traditional, smart):
    if traditional == 0: return 0
    return round(((traditional - smart) / traditional) * 100, 2)