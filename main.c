#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

void usage() {
    printf("syntax: pcap-test <net interface>\n");
    printf("example: pcap-test wlan0\n");
}

#pragma pack(push, 1)
typedef struct {
    uint8_t dstMAC[6];
    uint8_t srcMAC[6];
    uint16_t type;
} Frame;

typedef struct {
    uint8_t vhl;                    // version + IHL
    uint8_t tos;                    // TOS
    uint16_t totalLength;                 // Total Length
    uint16_t identification;        // Identification
    uint16_t flags3_FragOffset13;   // Flags 3 bits + Fragment offset 13 bits
    uint8_t ttl;                    // Time To Live
    uint8_t protocol;               // Protocol
    uint16_t headerChecksum;        // Header Checksum
    uint8_t srcIP[4];               // Source Address
    uint8_t dstIP[4];               // Destination Address
} Packet;

typedef struct {
    uint16_t srcPort;               // Source Port
    uint16_t dstPort;               // Destination Port
    uint32_t seqNumber;             // Sequence Number
    uint32_t ackNumber;             // Acknowledgement Number
    uint16_t dataOffset4_Flags12;   // Data Offset 4 bits + Flags 12 bits
    uint16_t windowSize;            // Window Size
    uint16_t checksum;              // Checksum
    uint16_t urgentPointer;         // Urgent Pointer
} Segment;
#pragma pack(pop)

typedef struct {
    char* dev_;
} Param;

Param param = {
    .dev_ = NULL
};

void printhex(const void* data, size_t size) {
    const unsigned char* bytes = (const unsigned char*)data;
    for (size_t i = 0; i < size; i++) {
        printf("%02X ", bytes[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("[stream end]\n");
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        usage();
        return -1;
    }
    
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* pcap = pcap_open_live(param.dev_, BUFSIZ, 1, 1000, errbuf);
    if (pcap == NULL) {
        fprintf(stderr, "pcap_open_live(%s) return NULL - %s\n", param.dev_, errbuf);
        return -1;
    }


    while (true) {
        struct pcap_pkthdr* header;
        const u_char* stream;

        int res = pcap_next_ex(pcap, &header, &stream);
        if (res == 0) continue;
        if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
            printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(pcap));
            break;
        }
    Segment* segment_mon = (Segment*)(stream + sizeof(Frame) + sizeof(Packet));
    uint16_t srcmon = ntohs(segment_mon->srcPort);
    uint16_t dstmon = ntohs(segment_mon->dstPort);

        if (srcmon == 80 || dstmon == 80) {
        printf("\n\n[start]\n%u bytes captured.\n", header->caplen);
        printhex(stream, header->caplen);

        // Parse Frame
        Frame* frame = (Frame*)stream;
        printf("\nFrame :\n");
        
        printhex(frame, 14);
        printf("dst MAC : %02X:%02X:%02X:%02X:%02X:%02X\n",
                frame->dstMAC[0],
                frame->dstMAC[1],
                frame->dstMAC[2],
                frame->dstMAC[3],
                frame->dstMAC[4],
                frame->dstMAC[5]
        );
        printf("src MAC : %02X:%02X:%02X:%02X:%02X:%02X\n",
                frame->srcMAC[0],
                frame->srcMAC[1],
                frame->srcMAC[2],
                frame->srcMAC[3],
                frame->srcMAC[4],
                frame->srcMAC[5]
        );
        printf("type : %04x\n", ntohl(frame->type));

        // Parse Packet
        Packet* packet = (Packet*)(stream + sizeof(Frame));
        printf("\nPacket :\n");
        
        printhex(packet, 20);
        printf("version & header length : %02X\n", packet->vhl);
        printf("tos : %02X\n", packet->tos);
        printf("total length : %d\n", ntohs(packet->totalLength));
        printf("identification : 0x%04X (%d)\n", ntohs(packet->identification), ntohs(packet->identification));
        printf("flags & fragment offset : %04X\n", packet->flags3_FragOffset13);
        printf("time to live : %d\n", packet->ttl);
        printf("protocol : %02X\n", packet->protocol);
        printf("header checksum : %04X\n", ntohs(packet->headerChecksum));
        printf("src IP : %u.%u.%u.%u\n",
                packet->srcIP[0],
                packet->srcIP[1],
                packet->srcIP[2],
                packet->srcIP[3]
        );
        printf("dst IP : %u.%u.%u.%u\n",
                packet->dstIP[0],
                packet->dstIP[1],
                packet->dstIP[2],
                packet->dstIP[3]
        );

        // Parse Segment
        Segment* segment = (Segment*)(stream + sizeof(Frame) + sizeof(Packet));
        printf("\nSegment :\n");

        printhex(segment, 20);
        printf("src Port : %d\n", ntohs(segment->srcPort));
        printf("dst Port : %d\n", ntohs(segment->dstPort));
        printf("sequence number : %d\n", ntohs(segment->seqNumber));
        printf("ack number : %d\n", ntohs(segment->ackNumber));
        printf("data offset & flags : %04X\n", segment->dataOffset4_Flags12);
        printf("window size : %d\n", ntohs(segment->windowSize));
        printf("checksum : 0x%04X\n", ntohs(segment->checksum));
        printf("urgent pointer : 0x%04X\n", ntohs(segment->urgentPointer));
        
        // Print HTTP Data
        // printf("\nHTTP Data :\n");
        // printf()

    }}

    pcap_close(pcap);

    return 0;
}
