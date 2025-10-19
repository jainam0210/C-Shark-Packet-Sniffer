// LLM Generated Code Begins
// Core parser implementation and shared globals
#include "cshark.h"

// globals: capture handle, buffers and session state
pcap_t *handle;
int packet_id_counter = 0;
struct CapturedPacket captured_packets[MAX_PACKETS];
int session_packet_count = 0;
int session_active = 0;
char *dev_name; // selected device name
volatile sig_atomic_t stop_capture_flag = 0; // set by signal handler

// print_payload: hex+ASCII dump of up to first 64 bytes
void print_payload(const u_char *payload, int len) {
    if (len <= 0) return;
    printf("        L7 (Payload): Data (%d bytes, showing first 64):\n", len);

    for (int i = 0; i < len && i < 64; i++) {
        if (i % 16 == 0) printf("          ");
        printf("%02x ", payload[i]);
        if (i % 16 == 15 || i == len - 1) {
            for (int j = 0; j < 15 - (i % 16); j++) printf("   ");
            printf("| ");
            for (int j = (i / 16) * 16; j <= i; j++) {
                if (isprint(payload[j])) printf("%c", payload[j]);
                else printf(".");
            }
            printf("\n");
        }
    }
}

void parse_packet(const u_char *packet, const struct pcap_pkthdr *pkthdr, int id) {
    if (pkthdr->caplen < sizeof(struct ether_header)) return;

    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n",
           id, pkthdr->ts.tv_sec, pkthdr->ts.tv_usec, pkthdr->len);

    const struct ether_header *eth = (struct ether_header *)packet;
    uint16_t ether_type = ntohs(eth->ether_type);
    const u_char *next_header = packet + sizeof(struct ether_header);
    int len = pkthdr->caplen - sizeof(struct ether_header);

    printf("  L2 (Ethernet): Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x | Src MAC: %02x:%02x:%02x:%02x:%02x:%02x | EtherType: ",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2], eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5],
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2], eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);

    switch (ether_type) {
        case ETHERTYPE_IP:   printf("IPv4 (0x%04x)\n", ether_type); parse_ip(next_header, len); break;
        case ETHERTYPE_IPV6: printf("IPv6 (0x%04x)\n", ether_type); parse_ipv6(next_header, len); break;
        case ETHERTYPE_ARP:  printf("ARP (0x%04x)\n", ether_type); parse_arp(next_header, len); break;
        default: printf("Unknown (0x%04x)\n", ether_type); break;
    }
    printf("\n");
}

void parse_ip(const u_char *packet, int len) {
    const struct ip *ip = (struct ip *)packet;
    int hlen = ip->ip_hl * 4;
    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip->ip_src), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &(ip->ip_dst), dst_ip, sizeof(dst_ip));

    printf("    L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %d | TTL: %d\n", src_ip, dst_ip, ip->ip_p, ip->ip_ttl);
    printf("               ID: 0x%x | Total Length: %d | Header Length: %d bytes\n", ntohs(ip->ip_id), ntohs(ip->ip_len), hlen);

    const u_char *next_header = packet + hlen;
    int payload_len = len - hlen;

    switch (ip->ip_p) {
        case IPPROTO_TCP: parse_tcp(next_header, payload_len); break;
        case IPPROTO_UDP: parse_udp(next_header, payload_len); break;
    }
}

void parse_ipv6(const u_char *packet, int len) {
    const struct ip6_hdr *ip6 = (struct ip6_hdr *)packet;
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &(ip6->ip6_src), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET6, &(ip6->ip6_dst), dst_ip, sizeof(dst_ip));

    uint32_t flow_label = ntohl(ip6->ip6_flow) & 0x000FFFFF;
    uint8_t traffic_class = (ntohl(ip6->ip6_flow) >> 20) & 0xFF;

    printf("    L3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip, dst_ip);
    printf("               Next Header: %d | Hop Limit: %d | Traffic Class: %d | Flow Label: 0x%x | Payload Length: %d\n",
           ip6->ip6_nxt, ip6->ip6_hlim, traffic_class, flow_label, ntohs(ip6->ip6_plen));

    const u_char *next_header = packet + sizeof(struct ip6_hdr);
    int payload_len = len - sizeof(struct ip6_hdr);

    switch (ip6->ip6_nxt) {
        case IPPROTO_TCP: parse_tcp(next_header, payload_len); break;
        case IPPROTO_UDP: parse_udp(next_header, payload_len); break;
    }
}

void parse_arp(const u_char *packet, int len) {
    const struct arphdr *arp = (struct arphdr *)packet;
    printf("    L3 (ARP): Operation: %s (%d)\n", (ntohs(arp->ar_op) == ARPOP_REQUEST) ? "Request" : "Reply", ntohs(arp->ar_op));
}

void parse_tcp(const u_char *packet, int len) {
    const struct tcphdr *tcp = (struct tcphdr *)packet;
    int hlen = tcp->th_off * 4;
    int sport = ntohs(tcp->th_sport), dport = ntohs(tcp->th_dport);

    printf("      L4 (TCP): Src Port: %d | Dst Port: %d | Seq: %u | Ack: %u\n",
           sport, dport, ntohl(tcp->th_seq), ntohl(tcp->th_ack));

    printf("                Flags: [%s%s%s%s%s%s] | Window: %d | Checksum: 0x%x | Header Length: %d bytes\n",
           (tcp->th_flags & TH_FIN) ? "FIN " : "", (tcp->th_flags & TH_SYN) ? "SYN " : "",
           (tcp->th_flags & TH_RST) ? "RST " : "", (tcp->th_flags & TH_PUSH) ? "PSH " : "",
           (tcp->th_flags & TH_ACK) ? "ACK " : "", (tcp->th_flags & TH_URG) ? "URG " : "",
           ntohs(tcp->th_win), ntohs(tcp->th_sum), hlen);

    print_payload(packet + hlen, len - hlen);
}

void parse_udp(const u_char *packet, int len) {
    const struct udphdr *udp = (struct udphdr *)packet;
    int sport = ntohs(udp->uh_sport), dport = ntohs(udp->uh_dport);
    printf("      L4 (UDP): Src Port: %d | Dst Port: %d | Length: %d | Checksum: 0x%x\n",
           sport, dport, ntohs(udp->uh_ulen), ntohs(udp->uh_sum));

    print_payload(packet + sizeof(struct udphdr), len - sizeof(struct udphdr));
}
// LLM Generated Code Ends