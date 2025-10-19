// LLM Generated Code Begins

// Central project header: types, constants and prototypes.
#ifndef CSHARK_H
#define CSHARK_H

#include <sys/types.h>

// Standard library includes used across files
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>
#include <stdbool.h> // Added for boolean types

// Networking and System Includes
#include <unistd.h>      // POSIX: STDIN_FILENO
#include <sys/select.h>  // POSIX: select() for stdin polling
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/if_arp.h>
#include <arpa/inet.h>

#ifndef u_char
// Basic unsigned byte type used for packet buffers
typedef unsigned char u_char;
#endif

#define MAX_PACKETS 1000 // Max packets to store in a session

// Struct to hold a copy of a captured packet
struct CapturedPacket {
    struct pcap_pkthdr header;
    u_char *packet_data;
    int id;
};

// --- Global variables shared across source files ---
extern pcap_t *handle;
extern int packet_id_counter;
extern struct CapturedPacket captured_packets[MAX_PACKETS];
extern int session_packet_count;
extern int session_active;
extern char *dev_name; // selected device name
extern volatile sig_atomic_t stop_capture_flag; // signal flag for stopping capture

// --- Function Prototypes ---
// (No changes to function prototypes)

// From parser.c
void parse_packet(const u_char *packet, const struct pcap_pkthdr *pkthdr, int id);
void parse_ip(const u_char *packet, int len);
void parse_ipv6(const u_char *packet, int len);
void parse_arp(const u_char *packet, int len);
void parse_tcp(const u_char *packet, int len);
void parse_udp(const u_char *packet, int len);
void print_payload(const u_char *payload, int len);

// From core.c
void cleanup(int signo);
void start_sniffing(char *dev, const char *filter_exp);
void packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet);
void inspect_session();
void free_session();
void list_devices(pcap_if_t **alldevs);

#endif // CSHARK_H

// LLM Generated Code Ends