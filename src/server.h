#ifndef __cs361_dhcp_server_h__
#define __cs361_dhcp_server_h__

#include <stdbool.h>
#include <stdint.h>

#include "dhcp.h"


extern bool debug;

typedef struct {
    char address[16];
    char chaddr[16];
    bool released;
} ipChaddrPair;

ssize_t serve_dhcp(int);

struct sockaddr_in build_address (const uint32_t , const char *);

int setup_server (const char *, int);

void build_packet(uint8_t **, size_t *, options_t *);

ipChaddrPair *getIpPair(ipChaddrPair **, uint8_t *, uint8_t);

bool compareChaddr(uint8_t *, uint8_t *, uint8_t );
bool isFree(ipChaddrPair **, const char *);

bool isBound(ipChaddrPair **, const char *);
#endif
