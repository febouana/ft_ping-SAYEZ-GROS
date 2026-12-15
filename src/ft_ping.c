#include "../include/ft_ping.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint16_t checksum(void *buf, size_t len)
{
	uint32_t       sum = 0;
	const uint8_t *p = buf;

	while (len > 1) 
    {
		sum += (uint16_t)((p[0] << 8) | p[1]);
		p += 2;
		len -= 2;
	}
	if (len)
		sum += (uint16_t)(p[0] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return htons((uint16_t)~sum);
}

static int resolve(t_ping *p)
{
	struct addrinfo hints, *res;

	ft_memset(&hints, 0, sizeof(hints));	
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_RAW;
	if (getaddrinfo(p->host, NULL, &hints, &res) != 0 || !res)
		return (-1);
	ft_memcpy(&p->dest, res->ai_addr, sizeof(p->dest));
	freeaddrinfo(res);
	inet_ntop(AF_INET, &p->dest.sin_addr, p->ip_str, sizeof(p->ip_str));
	return (0);
}

static int send_echo(t_ping *p)
{
	uint8_t         pkt[PKTLEN];
	struct icmp    *ic = (struct icmp *)pkt;
	struct timeval  tv;
	int             i;

	ft_memset(pkt, 0, sizeof(pkt));
	ic->icmp_type = ICMP_ECHO;
	ic->icmp_code = 0;
	ic->icmp_id = htons(p->id);
	ic->icmp_seq = htons(p->seq);
	gettimeofday(&tv, NULL);
	ft_memcpy(ic->icmp_data, &tv, sizeof(tv));
	for (i = sizeof(tv); i < DATALEN; i++)
		ic->icmp_data[i] = (uint8_t)i;
	ic->icmp_cksum = 0;
	ic->icmp_cksum = checksum(pkt, sizeof(pkt));
	p->seq++;
	if (sendto(p->sock, pkt, sizeof(pkt), 0, (struct sockaddr *)&p->dest, sizeof(p->dest)) < 0) 
    {
		perror("ping: sending packet");
		return (-1);
	}
	p->sent++;
	return (0);
}

static void handle_reply(t_ping *p, uint8_t *buf, ssize_t n)
{
	struct ip      *ip = (struct ip *)buf;
	struct icmp    *ic;
	struct timeval  now, sent;
	char            from[INET_ADDRSTRLEN];
	int             hl, len;
	double          rtt;

	if (n < (ssize_t)sizeof(struct ip))
		return;
	hl = ip->ip_hl << 2;
	if (n < hl + ICMP_MINLEN)
		return;
	len = (int)n - hl;
	ic = (struct icmp *)(buf + hl);
	inet_ntop(AF_INET, &ip->ip_src, from, sizeof(from));

	if (ic->icmp_type == ICMP_ECHOREPLY) 
    {
		if (ntohs(ic->icmp_id) != p->id || len < ICMP_MINLEN + (int)sizeof(sent))
			return;
		gettimeofday(&now, NULL);
		ft_memcpy(&sent, ic->icmp_data, sizeof(sent));
		rtt = (now.tv_sec - sent.tv_sec) * 1000.0 + (now.tv_usec - sent.tv_usec) / 1000.0;
		p->recv++;
		if (p->recv == 1 || rtt < p->rtt_min) 
            p->rtt_min = rtt;
		if (p->recv == 1 || rtt > p->rtt_max) 
            p->rtt_max = rtt;
		p->rtt_sum += rtt;
		p->rtt_sum2 += rtt * rtt;
		printf("%d bytes from %s: icmp_seq=%u ttl=%d time=%.3f ms\n", len, from, ntohs(ic->icmp_seq), ip->ip_ttl, rtt);
	}
    else 
    {
		struct ip   *oip = (struct ip *)ic->icmp_data;
		struct icmp *oic;
		int          ohl;

		if (len < ICMP_MINLEN + (int)sizeof(struct ip))
			return;
		ohl = oip->ip_hl << 2;
		if (len < ICMP_MINLEN + ohl + ICMP_MINLEN || oip->ip_p != IPPROTO_ICMP)
			return;
		oic = (struct icmp *)((uint8_t *)oip + ohl);
		if (oic->icmp_type != ICMP_ECHO || ntohs(oic->icmp_id) != p->id)
			return;
		printf("%d bytes from %s: %s\n", len, from, icmp_err_str(ic->icmp_type, ic->icmp_code));
		if (p->verbose)
			dump_ip_header(oip, oic);
	}
}

static void ping_loop(t_ping *data)
{
	sigset_t        block; //? contient les signaux qu'on veut bloquer temporairement, ici SIGINT
	sigset_t		orig; //? masque de signaux initial, sauvegardé pour pouvoir les restaurer. pselect utilise ce masque pendant son attente permettant de recevoir SIGINT 
	fd_set          rfds; //? ensemble de descripteurs surveilles par pselect. on y place data->sock
	struct timespec next, now, wait; //? h prevu pour le prochain envoi | h actuelle | duree max d'attente donne a pselect calcule jusqu'a next
	uint8_t         buf[1500];
	ssize_t         n; //? nb d'octets recu
	int             res;

	sigemptyset(&block); //? initialise block comme un ensemble vide par secu
	sigaddset(&block, SIGINT); //? on ajoute SIGINT
	sigprocmask(SIG_BLOCK, &block, &orig); //? bloque SIGINT et sauvegarde dans orig le masque precedent
	clock_gettime(CLOCK_MONOTONIC, &next);
	while (!g_stop)
    {
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec > next.tv_sec || (now.tv_sec == next.tv_sec && now.tv_nsec >= next.tv_nsec)) //? verifie si now a atteint ou depassé next pour send ou pas
        {
			send_echo(data);
			next.tv_sec += 1;
			continue;
		}
		wait.tv_sec = next.tv_sec - now.tv_sec;
		wait.tv_nsec = next.tv_nsec - now.tv_nsec;
		if (wait.tv_nsec < 0) 
        {
			wait.tv_sec--;
			wait.tv_nsec += 1000000000L;
		}
		FD_ZERO(&rfds);
		FD_SET(data->sock, &rfds);
		res = pselect(data->sock + 1, &rfds, NULL, NULL, &wait, &orig);
		if (res) 
        {
			if (errno == EINTR)
				continue;
			perror("ping: pselect");
			break;
		}
		if (res == 1) 
        {
			n = recv(data->sock, buf, sizeof(buf), 0);
			if (n > 0)
				handle_reply(data, buf, n);
		}
	}
	sigprocmask(SIG_SETMASK, &orig, NULL);
}

/*
RAPPEL OPT :
getopt() sert a parcourir les args et a reconnaitre les options (ici -v).
opt est une var entiere qui recoit le resultat de getopt().
optopt (dans le else) recoit l'option invalide, s'il en trouve une.
optind est le prochain arg (ici le nom de domaine) a examiner apres avoir consulter les options... 
...mais si optind >= argc c'est qu'il n'y a plus d'args (ici nom de domaine).
opterr controle l'affichage auto des erreurs de getopt. ce qu'on ne veut pas on a les notres (dans le else) donc declaration a 0 car initialement a 1 et afficherai qlq chose sinon.
*/
int main(int argc, char **argv)
{
	t_ping            data;
	struct sigaction  sa;
	int               opt;

	ft_memset(&data, 0, sizeof(data));
	opterr = 0; //? opterr n'affiche pas son propre msg d'erreur car == 0, on affiche le notre si besoin dans le else
	for (opt = 1; opt < argc; opt++) 
    {
		if (!ft_strcmp(argv[opt], "-?") || !ft_strcmp(argv[opt], "--help")) 
        {
			print_help();
			return (0);
		}
	}
	while ((opt = getopt(argc, argv, "v")) != -1) 
    {
		// printf("opt=%c|optind=%d\n", optopt, optind);
		if (opt == 'v')
			data.verbose = 1;
		else 
        {
			fprintf(stderr, "ping: invalid option -- '%c'\n", optopt);
			usage_error();
		}
	}
	// printf("optind=%d(after while)\n", optind);
	//? optind repart sur l'index du premier argument non option mm si depassé (ex: ./ft_ping example.com -v) et ne tombe pas dans le if 
	if (optind >= argc) 
    {
		fprintf(stderr, "ping: missing host operand\n");
		usage_error();
	}
	
	data.host = argv[optind];
	// printf("argv[optind]=%s\n", argv[optind]);
	if (resolve(&data) < 0) 
    {
		fprintf(stderr, "ping: unknown host\n");
		return (1);
	}
	data.sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (data.sock < 0) 
    {
		fprintf(stderr, "ping: Lacking privilege for icmp socket.\n"); //? sudo
		return (1);
	}
	data.id = getpid() & 0xffff; //? & 0xffff conserve seulement les 16 bits de poids faible du PID. 0xffff correspond à seize bits à 1. C’est adapté parce que p.id est un uint16_t et que le champ identifiant ICMP fait 16 bits. Cet identifiant sert ensuite à reconnaître les réponses qui correspondent aux requêtes envoyées par ce processus. Le masque est explicite, mais comme p.id est déjà un uint16_t, l’affectation tronquerait de toute façon les bits au-delà de 16. Dans send_echo, htons(p->id) convertit ensuite l’identifiant en ordre d’octets réseau pour le paquet.
	ft_memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sigint;
	sigaction(SIGINT, &sa, NULL); //? ctrl+C
	printf("PING %s (%s): %d data bytes", data.host, data.ip_str, DATALEN);
	if (data.verbose) //? indique en plus si -v l'id du process
		printf(", id 0x%04x = %u", data.id, data.id); 
	printf("\n");
	ping_loop(&data);
	print_stats(&data);
	close(data.sock);
	return (data.recv > 0 ? 0 : 1);
}

//*TODOLIST:
//- (((j'ai sauté la revolution DNS avec resolve)))
//- reprendre lecture/revision a partir de ping_lopp()/send_echo()

/*
!Foutre ping stats dans une boucle si plusieurs args pour gerer ce cas ? : 
 » iping google.com google.com google.com
PING google.com (142.251.39.206): 56 data bytes
64 bytes from 142.251.39.206: icmp_seq=0 ttl=115 time=3.046 ms
64 bytes from 142.251.39.206: icmp_seq=1 ttl=115 time=3.347 ms
^C--- google.com ping statistics ---
2 packets transmitted, 2 packets received, 0% packet loss
round-trip min/avg/max/stddev = 3.046/3.196/3.347/0.151 ms
PING google.com (142.251.39.206): 56 data bytes
--- google.com ping statistics ---
1 packets transmitted, 0 packets received, 100% packet loss
PING google.com (142.251.39.206): 56 data bytes
--- google.com ping statistics ---
1 packets transmitted, 0 packets received, 100% packet loss
*/
