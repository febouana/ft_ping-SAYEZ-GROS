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

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_RAW;
	if (getaddrinfo(p->host, NULL, &hints, &res) != 0 || !res)
		return (-1);
	memcpy(&p->dest, res->ai_addr, sizeof(p->dest));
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

	memset(pkt, 0, sizeof(pkt));
	ic->icmp_type = ICMP_ECHO;
	ic->icmp_code = 0;
	ic->icmp_id = htons(p->id);
	ic->icmp_seq = htons(p->seq);
	gettimeofday(&tv, NULL);
	memcpy(ic->icmp_data, &tv, sizeof(tv));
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
		memcpy(&sent, ic->icmp_data, sizeof(sent));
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

static void ping_loop(t_ping *p)
{
	sigset_t        block, orig;
	fd_set          rfds;
	struct timespec next, now, wait;
	uint8_t         buf[1500];
	ssize_t         n;
	int             r;

	sigemptyset(&block);
	sigaddset(&block, SIGINT);
	sigprocmask(SIG_BLOCK, &block, &orig);
	clock_gettime(CLOCK_MONOTONIC, &next);
	while (!g_stop) 
    {
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec > next.tv_sec || (now.tv_sec == next.tv_sec && now.tv_nsec >= next.tv_nsec)) 
        {
			send_echo(p);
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
		FD_SET(p->sock, &rfds);
		r = pselect(p->sock + 1, &rfds, NULL, NULL, &wait, &orig);
		if (r < 0) 
        {
			if (errno == EINTR)
				continue;
			perror("ping: pselect");
			break;
		}
		if (r == 1) 
        {
			n = recv(p->sock, buf, sizeof(buf), 0);
			if (n > 0)
				handle_reply(p, buf, n);
		}
	}
	sigprocmask(SIG_SETMASK, &orig, NULL);
}

/*
getopt() sert a parcourir les args et a reconnaitre les options (// -v)
opt est une var entiere qui recoit le resultat de getopt()
*/
int main(int argc, char **argv)
{
	t_ping            p;
	struct sigaction  sa;
	int               opt;

	memset(&p, 0, sizeof(p));
	opterr = 0;
	for (opt = 1; opt < argc; opt++) 
    {
		if (!strcmp(argv[opt], "-?") || !strcmp(argv[opt], "--help")) 
        {
			print_help();
			return (0);
		}
	}
	while ((opt = getopt(argc, argv, "v")) != -1) 
    {
		if (opt == 'v')
			p.verbose = 1;
		else 
        {
			fprintf(stderr, "ping: invalid option -- '%c'\n", optopt);
			usage_error();
		}
	}
	if (optind >= argc) 
    {
		fprintf(stderr, "ping: missing host operand\n");
		usage_error();
	}
	p.host = argv[optind];
	if (resolve(&p) < 0) 
    {
		fprintf(stderr, "ping: unknown host\n");
		return (1);
	}
	p.sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (p.sock < 0) 
    {
		fprintf(stderr, "ping: Lacking privilege for icmp socket.\n");
		return (1);
	}
	p.id = getpid() & 0xffff;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sigint;
	sigaction(SIGINT, &sa, NULL);

	printf("PING %s (%s): %d data bytes", p.host, p.ip_str, DATALEN);
	if (p.verbose)
		printf(", id 0x%04x = %u", p.id, p.id);
	printf("\n");
	ping_loop(&p);
	print_stats(&p);
	close(p.sock);
	return (p.recv > 0 ? 0 : 1);
}
