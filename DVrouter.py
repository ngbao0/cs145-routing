####################################################
# DVrouter.py
# Name: Nguyen Gia Bao
# HUID: 24020402
#####################################################

import json
from router import Router
from packet import Packet


class DVrouter(Router):
    """Distance vector routing protocol implementation."""

    INFINITY = 16

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0

        # port -> {"addr": endpoint, "cost": cost}
        self.neighbors = {}
        # neighbor_addr -> {dest_addr: cost}
        self.neighbor_dvs = {}
        # dest_addr -> min_cost
        self.dv = {self.addr: 0}
        # dest_addr -> out_port
        self.forwarding_table = {}

    def _recompute(self):
        """Recompute distance vector and forwarding table using Bellman-Ford."""
        destinations = {self.addr}
        for info in self.neighbors.values():
            destinations.add(info["addr"])
        for ndv in self.neighbor_dvs.values():
            destinations.update(ndv.keys())

        new_dv = {self.addr: 0}
        new_ft = {}

        for dest in destinations:
            if dest == self.addr:
                continue

            best_cost = self.INFINITY
            best_port = None

            for port, info in self.neighbors.items():
                nbr_addr = info["addr"]
                link_cost = info["cost"]

                # Direct link cost (crucial for reaching clients that never send DVs)
                if dest == nbr_addr and link_cost < best_cost:
                    best_cost = link_cost
                    best_port = port

                # Cost via neighbor's distance vector
                nbr_dv = self.neighbor_dvs.get(nbr_addr, {})
                if dest in nbr_dv:
                    total_cost = link_cost + nbr_dv[dest]
                    if total_cost < best_cost:
                        best_cost = total_cost
                        best_port = port

            if best_cost < self.INFINITY and best_port is not None:
                new_dv[dest] = best_cost
                new_ft[dest] = best_port

        changed = (new_dv != self.dv) or (new_ft != self.forwarding_table)
        self.dv = new_dv
        self.forwarding_table = new_ft
        return changed

    def _broadcast_dv(self):
        """Broadcast distance vector to all neighbors with Poisoned Reverse."""
        for port, info in self.neighbors.items():
            nbr_addr = info["addr"]
            dv_to_send = {}
            for dest, cost in self.dv.items():
                if dest != self.addr and self.forwarding_table.get(dest) == port:
                    dv_to_send[dest] = self.INFINITY
                else:
                    dv_to_send[dest] = cost

            pkt = Packet(
                Packet.ROUTING,
                self.addr,
                nbr_addr,
                content=json.dumps(dv_to_send),
            )
            self.send(port, pkt)

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out_port = self.forwarding_table.get(packet.dst_addr)
            if out_port is not None:
                self.send(out_port, packet)
        else:
            if port not in self.neighbors:
                return
            sender = packet.src_addr
            received_dv = json.loads(packet.content)
            if self.neighbor_dvs.get(sender) != received_dv:
                self.neighbor_dvs[sender] = received_dv
                if self._recompute():
                    self._broadcast_dv()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.neighbors[port] = {"addr": endpoint, "cost": cost}
        self._recompute()
        self._broadcast_dv()

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port in self.neighbors:
            removed_addr = self.neighbors[port]["addr"]
            del self.neighbors[port]

            still_connected = any(
                info["addr"] == removed_addr for info in self.neighbors.values()
            )
            if not still_connected:
                self.neighbor_dvs.pop(removed_addr, None)

            if self._recompute():
                self._broadcast_dv()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._broadcast_dv()

    def __repr__(self):
        return f"DVrouter(addr={self.addr}, dv={self.dv})"
