#include <arpa/inet.h>
#include <assert.h>
#include <netdb.h>
#include <netinet/in.h>
#include <semaphore.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <sys/time.h>

#include "dhcp.h"
#include "format.h"
#include "port_utils.h"
#include "server.h"


#define MAX_IPS 5

size_t BUFFER_SIZE = 1024;
const char *ipAddresses[] = {
  "192.168.1.1",
  "192.168.1.2",
  "192.168.1.3",
  "192.168.1.4"
};


char currentAddress[16];
char currentChaddr[16];
int ipCounter =0; 
int pairCount = 0; 


 ssize_t serve_dhcp(int timeout) {
    int sentBytes = 0;
    char *protocol = get_port();
    // setup udp server
    int socketfd = setup_server(protocol, timeout);
    if (socketfd < 0)
        return -1;

    ipChaddrPair *pairs = NULL;

    while (1) {
      printf("%d\n", ipCounter);
      printf("%d\n", pairCount);

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(struct sockaddr_in));
        socklen_t addrlen = sizeof(addr);
        char buffer[BUFFER_SIZE];
        memset(buffer, 0, sizeof(buffer));

        // receive the client message
        int nbytes = recvfrom(socketfd, buffer, sizeof(buffer), 0, (struct sockaddr*)&addr, &addrlen);
        if (nbytes <= 0) {
            perror("recvfrom failed");
            close(socketfd);
            return -1;
        }

        uint8_t *packet = calloc(1, BUFFER_SIZE); 
        size_t size = sizeof(msg_t);
        memcpy(packet, buffer, sizeof(msg_t));

        // make the packet properties easily accessible 
        msg_t *dhcp = (msg_t *) packet;
        dhcp->op = 2;

        // determine chaddr/ip
        ipChaddrPair *currentPair = getIpPair(&pairs, dhcp->chaddr, dhcp->hlen);

        printf("Current IP: %s\n", currentPair ? currentPair->address : "Not found");
        printf("Current Chaddr: %02x:%02x:%02x:%02x:%02x:%02x\n", dhcp->chaddr[0], dhcp->chaddr[1], dhcp->chaddr[2],dhcp->chaddr[3], dhcp->chaddr[4], dhcp->chaddr[5]);
        struct in_addr myAddr;
        if (currentPair) {
            strncpy(currentAddress, currentPair->address, sizeof(currentAddress) - 1);
            inet_pton(AF_INET, currentAddress, &myAddr);
            dhcp->yiaddr = myAddr;
        }

        // Declare options struct
        options_t opts;
        memset(&opts, 0, sizeof(opts));
        get_options((uint8_t *)buffer + sizeof(msg_t) + 4, (uint8_t *)buffer + nbytes - 1, &opts);

        if(opts.request && *(opts.type) == DHCPREQUEST)
        {
          if(isFree(&pairs, inet_ntoa(*(struct in_addr*)&opts.request->s_addr)))
          {
            dhcp->yiaddr = *opts.request;
          };
        }
        
        // Handle DHCPRELEASE
        if (*(opts.type) == DHCPRELEASE) {
          printf("Received DHCPRELEASE from %s\n", dhcp->chaddr);

          // Log the release but don't remove the pair
          for (int i = 0; i < pairCount; i++) {
              if (strncmp(pairs[i].chaddr, (char*)dhcp->chaddr, 16) == 0) {
                  printf("Client %s is releasing IP %s\n", pairs[i].chaddr, pairs[i].address);
                  pairs[i].released = true;
                  ipCounter--;
                  break;
              }
          }
          free(packet);
          continue;
        }


        if (!currentPair) {
            opts.type = (uint8_t *) DHCPNAK;
        }
        
        build_packet(&packet, &size, &opts);

        sentBytes += sendto(socketfd, packet, size, 0, (struct sockaddr*)&addr, addrlen);
        if (sentBytes < 0) {
            perror("sendto failed");
            close(socketfd);
            free(packet);
            return -1;
        }

        free(packet);

    }

    return sentBytes;
}

struct sockaddr_in
build_address (const uint32_t ip, const char *protocol)
{

  struct sockaddr_in localhost;
  memset (&localhost, 0, sizeof (localhost));
  localhost.sin_addr.s_addr = htonl (ip);
  char *endptr;
  int portnum = strtol (protocol, &endptr, 10);
  localhost.sin_port = htons (portnum);
  localhost.sin_family = AF_INET;

  return localhost;
}

int
setup_server (const char *protocol, int time)
{

  struct sockaddr_in localhost = build_address (0x7f000001, protocol);

  struct addrinfo server;
  memset (&server, 0, sizeof (server));
  server.ai_family = AF_INET;          
  server.ai_socktype = SOCK_DGRAM;   
  server.ai_flags = AI_PASSIVE;       
  server.ai_protocol = IPPROTO_UDP;    
  server.ai_addrlen = sizeof(struct sockaddr_in);
  server.ai_addr = (struct sockaddr *)&localhost;

  int socketfd = socket (server.ai_family, server.ai_socktype, 0);
  assert (socketfd >= 0);


  int sockopt = 1;
  setsockopt (socketfd, SOL_SOCKET, SO_REUSEADDR, (const void *)&sockopt,
              sizeof (int));

  struct timeval timeout = { time, 0 };
  setsockopt (socketfd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&timeout,
              sizeof (timeout));

  // Now, get the localhost address information and bind the socket to it.
  // Note that 0x7f000001 is the numeric version of 127.0.0.1. If the bind()
  // fails, close the socket and return -1.

  if (bind (socketfd, server.ai_addr, server.ai_addrlen) != 0)
    {
      perror("Bind failed");
      close (socketfd);
      return -1;
    }
  return socketfd;
}

void 
build_packet(uint8_t **packet, size_t *size, options_t *opts) {
  //build discover resonse
  msg_t *dhcp = (msg_t*) (*packet);
  switch(*(opts->type))
  {

    case DHCPDISCOVER:
      if(ipCounter <5){
        struct in_addr server_ip;
        inet_pton(AF_INET, "192.168.1.0", &server_ip);  
        uint8_t type = DHCPOFFER;
        dhcp->ciaddr.s_addr = 0;
        *packet = append_cookie(*packet, size);
        *packet = append_option(*packet, size, DHCP_opt_msgtype, 1, &type);

        int lease = 2592000;
        lease = htonl(lease); 
        *packet = append_option(*packet, size, DHCP_opt_lease, 4, (uint8_t *)&lease);

        *packet = append_option(*packet, size, DHCP_opt_sid, 4, (uint8_t *)&server_ip.s_addr);
        *packet = append_option(*packet, size, DHCP_opt_end, 0, NULL);
        break;
      }

    case DHCPREQUEST:
      if(ipCounter <=5)
      {
        struct in_addr serverIp;
        inet_pton(AF_INET, "192.168.1.0", &serverIp);  
        if (opts->sid && opts->sid->s_addr == serverIp.s_addr && ipCounter <5)
        {
            uint8_t type = DHCPACK;
            *packet = append_cookie(*packet, size);
            *packet = append_option(*packet, size, DHCP_opt_msgtype, 1, &type);

            int time = 2592000;
            time = htonl(time);  
            *packet = append_option(*packet, size, DHCP_opt_lease, 4, (uint8_t *)&time);

            *packet = append_option(*packet, size, DHCP_opt_sid, 4, (uint8_t *)&serverIp.s_addr);
            *packet = append_option(*packet, size, DHCP_opt_end, 0, NULL);
            printf("ACK fully appended\n");
            break;
        }
      }
    
    case DHCPNAK:
    default: 
        ;
        uint8_t type = DHCPNAK;
        struct in_addr serverIp;
        struct in_addr nakAddr;
        inet_pton(AF_INET, "0.0.0.0", &nakAddr);
        dhcp->yiaddr = nakAddr;
        *packet = append_cookie(*packet, size);
        *packet = append_option(*packet, size, DHCP_opt_msgtype, 1, &type);
        *packet = append_option(*packet, size, DHCP_opt_sid, 4, (uint8_t *)&serverIp.s_addr);
        *packet = append_option(*packet, size, DHCP_opt_end, 0, NULL);
        break;
  }
  
}

ipChaddrPair 
*getIpPair(ipChaddrPair **pairs, uint8_t *chaddr, uint8_t hlen) {
  // Check if client already has a pair
  bool found = false;
  for (int i = 0; i < pairCount; i++) {
      if (compareChaddr((uint8_t *)(*pairs)[i].chaddr, chaddr, hlen)) {
        // The hardware addresses match, return this pair
        if ((*pairs)[i].released) {
            (*pairs)[i].released = false;
            printf("Pair was found\n");
            found = true;
        }
        return &(*pairs)[i];
      }
  }

  // If the client does not already have an IP, and ipPairs is not 4, add earliest unbound ip
  if (pairCount < MAX_IPS && found ==false) 
  {
      printf("Client was not found\n");
      ipChaddrPair *temp = realloc(*pairs, (pairCount + 1) * sizeof(ipChaddrPair));
      if (!temp) return NULL;

      *pairs = temp;
      ipChaddrPair *newPair = &(*pairs)[pairCount];

      //new code
      for(int i=0; i<MAX_IPS; i++)
      {
        if(!isBound(pairs, ipAddresses[i]))
        {
          strncpy(newPair->address, ipAddresses[i], 16);
          memcpy(newPair->chaddr, chaddr, 16);
          newPair->released = false;
          break;
        }
      }

      pairCount++;
      ipCounter++;

      return newPair;
  }

  // If no space for new IPs, return NULL
  return NULL;
}

bool 
isFree(ipChaddrPair **pairs, const char *requestedAddress) {
  for (int i = 0; i < pairCount; i++) {
      // Check if the address is in use and not released
      if (strncmp((*pairs)[i].address, requestedAddress, 16) == 0 && !(*pairs)[i].released) {
          return false; 
      }
  }
  return true; 
}

bool
isBound(ipChaddrPair **pairs, const char *requestedAddress){
    for (int i = 0; i < pairCount; i++) {
      // Check if the address is bound to a chaddr
      if (strncmp((*pairs)[i].address, requestedAddress, 16) == 0) {
          return true; 
      }
  }
  return false; 
}
bool compareChaddr(uint8_t *chaddr1, uint8_t *chaddr2, uint8_t hlen) {
  if (memcmp(chaddr2, chaddr1, hlen) == 0) {
          return true;  // Return false as soon as a mismatch is found
  }
  return false;  // Return true if all bytes match
}