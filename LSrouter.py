####################################################
# LSrouter.py
# Name: Nguyen Gia Bao
# HUID: 24020402
#####################################################

import heapq
import json
from router import Router
from packet import Packet


class LSrouter(Router):
    """Link state routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0

        self.seq_num = 0
        # port -> {"addr": endpoint, "cost": cost}
        self.neighbors = {}
        # endpoint_addr -> port
        self.addr_to_port = {}
        # router_addr -> {"seq": int, "links": {neighbor_addr: cost}}
        self.lsdb = {}
        # dest_addr -> out_port
        self.forwarding_table = {}

    def _get_own_links(self):
        """Return dict of {neighbor_addr: min_cost} for directly attached links."""
        links = {}
        for info in self.neighbors.values():
            nbr = info["addr"]
            cost = info["cost"]
            if nbr not in links or cost < links[nbr]:
                links[nbr] = cost
        return links

    def _recompute_forwarding_table(self):
        """Run Dijkstra's algorithm over the link-state database."""
        adj = {}
        for router_addr, entry in self.lsdb.items():
            adj.setdefault(router_addr, {})
            for nbr_addr, cost in entry["links"].items():
                adj[router_addr][nbr_addr] = cost
                adj.setdefault(nbr_addr, {})

        dist = {self.addr: 0}
        first_hop = {}
        pq = [(0, self.addr)]

        while pq:
            d, u = heapq.heappop(pq)
            if d > dist.get(u, float("inf")):
                continue
            for v, weight in adj.get(u, {}).items():
                nd = d + weight
                if nd < dist.get(v, float("inf")):
                    dist[v] = nd
                    first_hop[v] = v if u == self.addr else first_hop[u]
                    heapq.heappush(pq, (nd, v))

        new_ft = {}
        for dest, nhop in first_hop.items():
            if nhop in self.addr_to_port:
                new_ft[dest] = self.addr_to_port[nhop]
        self.forwarding_table = new_ft

    def _broadcast_own_ls(self, increment_seq=True):
        """Update local LSDB entry and flood own link state to all neighbors."""
        if increment_seq:
            self.seq_num += 1
        own_links = self._get_own_links()
        self.lsdb[self.addr] = {"seq": self.seq_num, "links": own_links}
        self._recompute_forwarding_table()

        payload = json.dumps({
            "origin": self.addr,
            "seq": self.seq_num,
            "links": own_links,
        })
        for port, info in self.neighbors.items():
            pkt = Packet(Packet.ROUTING, self.addr, info["addr"], content=payload)
            self.send(port, pkt)

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out_port = self.forwarding_table.get(packet.dst_addr)
            if out_port is not None:
                self.send(out_port, packet)
        else:
            data = json.loads(packet.content)
            origin = data["origin"]
            seq = data["seq"]
            links = data["links"]

            if origin == self.addr:
                return

            current = self.lsdb.get(origin)
            if current is None or seq > current["seq"]:
                self.lsdb[origin] = {"seq": seq, "links": links}
                self._recompute_forwarding_table()

                # Flood to all neighbors except the incoming port
                for out_port, info in self.neighbors.items():
                    if out_port != port:
                        fwd_pkt = Packet(
                            Packet.ROUTING,
                            self.addr,
                            info["addr"],
                            content=packet.content,
                        )
                        self.send(out_port, fwd_pkt)

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.neighbors[port] = {"addr": endpoint, "cost": cost}
        self.addr_to_port[endpoint] = port
        self._broadcast_own_ls(increment_seq=True)

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port in self.neighbors:
            removed_addr = self.neighbors[port]["addr"]
            del self.neighbors[port]

            # Rebuild addr_to_port in case of parallel links
            self.addr_to_port = {
                info["addr"]: p for p, info in self.neighbors.items()
            }
            if removed_addr not in self.addr_to_port:
                self.lsdb.pop(removed_addr, None)

            self._broadcast_own_ls(increment_seq=True)

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._broadcast_own_ls(increment_seq=True)

    def __repr__(self):
        return f"LSrouter(addr={self.addr}, seq={self.seq_num})"
