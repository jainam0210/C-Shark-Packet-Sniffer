// LLM Generated Code Begins
#include "cshark.h"

// main: parse device list, show menu, dispatch user choices
int main() {
    pcap_if_t *alldevs, *d;
    int choice = 0, i = 0;

    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("=========================================\n");

    // enumerate network interfaces and count them
    list_devices(&alldevs);
    for (d = alldevs; d; d = d->next) i++;
    if (i == 0) {
        printf("\nNo interfaces found. Run with sudo.\n");
        return 1;
    }

    printf("Select an interface to sniff (1-%d): ", i);
    if (scanf("%d", &choice) != 1 || choice < 1 || choice > i) {
        fprintf(stderr, "Invalid selection.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    for (d = alldevs, i = 0; i < choice - 1; d = d->next, i++);
    // save chosen device globally for reuse and cleanup
    dev_name = strdup(d->name);
    pcap_freealldevs(alldevs);

    // main interactive menu loop
    int menu_choice;
    while (1) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n", dev_name);
        printf("1. Start Sniffing (All Packets)\n2. Start Sniffing (With Filters)\n3. Inspect Last Session\n4. Exit C-Shark\n");
        printf("Enter your choice: ");
        if (scanf("%d", &menu_choice) != 1) {
            // Handle Ctrl+D or non-integer input
            break;
        }

    // dispatch the selected menu option
    switch (menu_choice) {
            case 1:
                start_sniffing(dev_name, NULL);
                break;
            case 2: {
                int f_choice;
                printf("\n--- Filter Options ---\n1. TCP\n2. UDP\n3. ARP\n4. DNS (port 53)\n5. HTTP (port 80)\n6. HTTPS (port 443)\nSelect a filter: ");
                scanf("%d", &f_choice);
                const char* f = NULL;
                switch(f_choice) {
                    case 1: f = "tcp"; break;
                    case 2: f = "udp"; break;
                    case 3: f = "arp"; break;
                    case 4: f = "port 53"; break;
                    case 5: f = "port 80"; break;
                    case 6: f = "port 443"; break;
                    default: printf("Invalid filter option.\n"); continue;
                }
                start_sniffing(dev_name, f);
                break;
            }
            case 3:
                inspect_session();
                break;
            case 4:
                goto exit_loop; // exit to cleanup and quit
            default:
                printf("Invalid option.\n");
                break;
        }
    }

exit_loop:
    printf("\nExiting C-Shark. Goodbye!\n");
    free_session();
    free(dev_name);
    return 0;
}
// LLM Generated Code Ends