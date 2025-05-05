#include <getopt.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/time.h>
#include "dhcp.h"
#include "format.h"
#include "port_utils.h"
#include "server.h"

int get_args (int, char **, int*);
bool sPassed = false;
bool debug = false;
int 
main(int argc, char **argv)
{
  int duration = 0;
  if (get_args(argc, argv, &duration) < 0)
  {
    return EXIT_FAILURE;
  }

  if (debug)
    fprintf(stderr, "Shutting down\n");

  ssize_t bytes = serve_dhcp(duration);
  printf("Bytes written to socket: %zd\n", bytes);  
  return EXIT_SUCCESS;
}

int
get_args(int argc, char **argv, int* time)
{
  int opt;

  while ((opt = getopt(argc, argv, "ds:")) != -1)
    {
      switch (opt)
        {
        case 'd':
          debug = true;
          break;
        case 's':
          sPassed = true;
          long int timeLong = strtol(optarg, NULL, 10); \
          *time = (int) timeLong;
          break;
        default:
          return -1;
        }
    }

  return sPassed; 
}
