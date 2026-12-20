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

#define DATALEN 56 //? taille données envoyées apres en-tete icmp (ICMP_MINLEN) de 8octets
#define PKTLEN  (ICMP_MINLEN + DATALEN) //? taille maximale du paquet 64octets entre l'en-tete et les données (On ne gere pas nous meme l'en tete IPv4, mais elle est bien gérée par le noyau)

typedef struct s_ping {
	int                 sock; //? socket ICMP
	int                 opt_verbose;
	uint16_t            id; //? identifie les pkt de ce processus
	uint16_t            seq;
	struct sockaddr_in  dest; //? adresse IPv4 (a joindre)
	char                ip_str[INET_ADDRSTRLEN]; //? adresse ip en texte (a joindre)
	char               *host; //? garde le nom fourni en arg (a joindre)
	long                sent; //? compteur pkt envoi
	long                recv; //? compteur pkt recu
	double              rtt_min; //? sert a calculer les stats de temps aller-retour, la moyenne et l'ecart-type
	double              rtt_max; //?/
	double              rtt_sum; //?/
	double              rtt_sum2; //?/
} t_ping;

// ft_ping_display.c
void 			usage_error(void);
void 			print_help(void);
const char 		*icmp_err_str(int type, int code);
void 			dump_ip_header(const struct ip *ip, const struct icmp *ic);
void 			print_stats(t_ping *p);

// ft_ping_utils.c
int				ft_strcmp(char *s1, char *s2);
void			*ft_memset(void *str, int c, size_t n);
void			*ft_memcpy(void *dest, const void *src, size_t len);

#endif