#ifndef FT_PING_H
# define FT_PING_H
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DATALEN 56
#define PKTLEN  (ICMP_MINLEN + DATALEN)

typedef struct s_ping {
	int                 sock;
	int                 verbose;
	uint16_t            id;
	uint16_t            seq;
	struct sockaddr_in  dest;
	char                ip_str[INET_ADDRSTRLEN];
	char               *host;
	long                sent;
	long                recv;
	double              rtt_min;
	double              rtt_max;
	double              rtt_sum;
	double              rtt_sum2;
} t_ping;

#endif