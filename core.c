// LLM Generated Code Begins
#include "cshark.h"

// cleanup: signal handler (Ctrl+C) sets flag to stop capture loop
void cleanup(int signo) {
    if (signo == SIGINT) {
        stop_capture_flag = 1; // request capture stop
    }
}

// free_session: release memory from previous session
void free_session() {
    for (int i = 0; i < session_packet_count; i++) {
        free(captured_packets[i].packet_data);
    }
    session_packet_count = 0;
    session_active = 0;
}

// packet_handler: called by pcap for every captured packet
void packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    packet_id_counter++;
    parse_packet(packet, pkthdr, packet_id_counter);

    if (session_packet_count < MAX_PACKETS) {
        struct CapturedPacket *cp = &captured_packets[session_packet_count];
        cp->id = packet_id_counter;
        cp->header = *pkthdr;
        cp->packet_data = malloc(pkthdr->caplen);
        if (cp->packet_data) {
            memcpy(cp->packet_data, packet, pkthdr->caplen);
            session_packet_count++;
        }
    }
}

// Rewritten function to handle both Ctrl+C and Ctrl+D
void start_sniffing(char *dev, const char *filter_exp) {
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;

    free_session();
    session_active = 1;
    packet_id_counter = 0;

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
        return;
    }

    // compile and apply BPF filter if provided
    if (filter_exp != NULL) {
        if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
            fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
            pcap_close(handle);
            return;
        }
        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
            pcap_freecode(&fp);
            pcap_close(handle);
            return;
        }
        pcap_freecode(&fp);
    }

    // prepare to capture and handle Ctrl+C via signal
    stop_capture_flag = 0;
    signal(SIGINT, cleanup);

    printf("\n[C-Shark] Starting capture on '%s'. Press Ctrl+C to stop, or Ctrl+D to exit.\n", dev);
    printf("---------------------------------------------------------------------------\n");

    // Main capture loop: process small batches and poll stdin for EOF
    while (!stop_capture_flag) {
        pcap_dispatch(handle, 10, packet_handler, NULL);

        // non-blocking check whether stdin has data (detect EOF)
        struct timeval tv = {0, 0};
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(STDIN_FILENO, &fds);
        select(STDIN_FILENO + 1, &fds, NULL, NULL, &tv);

        if (FD_ISSET(STDIN_FILENO, &fds)) {
            if (getchar() == EOF) {
                printf("\nCtrl+D detected. Exiting application.\n");
                free_session();
                free(dev_name);
                pcap_close(handle);
                exit(0);
            }
        }
    }

    // This part is reached when Ctrl+C is pressed
    printf("\nStopping capture...\n");
    pcap_close(handle);
    handle = NULL;
}

void inspect_session() {
    if (!session_active || session_packet_count == 0) {
        printf("No session has been run yet or no packets were captured.\n");
        return;
    }

    printf("\n--- Last Session Summary ---\n");
    for (int i = 0; i < session_packet_count; i++) {
        printf("ID: %-5d | Length: %-5d bytes\n", captured_packets[i].id, captured_packets[i].header.len);
    }

    int choice = 0;
    printf("Enter Packet ID to inspect (or 0 to return): ");
    scanf("%d", &choice);
    if (choice == 0) return;

    for (int i = 0; i < session_packet_count; i++) {
        if (captured_packets[i].id == choice) {
            printf("\n--- Detailed Inspection of Packet #%d ---\n", choice);
            parse_packet(captured_packets[i].packet_data, &captured_packets[i].header, choice);
            return;
        }
    }
    printf("Packet ID %d not found in the last session.\n", choice);
}

void list_devices(pcap_if_t **alldevs) {
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0;
    pcap_if_t *d;

    printf("[C-Shark] Searching for available interfaces...\n");
    if (pcap_findalldevs(alldevs, errbuf) == -1) {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        exit(1);
    }
    for (d = *alldevs; d; d = d->next) {
        printf("%d. %s", ++i, d->name);
        if (d->description) printf(" (%s)", d->description);
        printf("\n");
    }
}
// LLM Generated Code Ends