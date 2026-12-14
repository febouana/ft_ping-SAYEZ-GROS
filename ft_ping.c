#include "ft_ping.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void usage_error(void)
{
	fprintf(stderr, "Try 'ping -?' for more information.\n");
	exit(64);
}

static void print_help(void)
{
	printf("Usage: ft_ping [OPTION...] HOST ...\n");
	printf("Send ICMP ECHO_REQUEST packets to network hosts.\n\n");
	printf(" Options:\n");
	printf("  -v, --verbose              verbose output\n");
	printf("  -?, --help                 give this help list\n\n");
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

static const char *icmp_err_str(int type, int code)
{
	switch (type) 
    {
	case ICMP_DEST_UNREACH:
		switch (code) {
            case ICMP_NET_UNREACH:  return ("Destination Net Unreachable");
            case ICMP_HOST_UNREACH: return ("Destination Host Unreachable");
            case ICMP_PROT_UNREACH: return ("Destination Protocol Unreachable");
            case ICMP_PORT_UNREACH: return ("Destination Port Unreachable");
            case ICMP_FRAG_NEEDED:  return ("frag needed and DF set");
            default:                return ("Dest Unreachable, Bad Code");}
	case ICMP_SOURCE_QUENCH: return ("Source Quench");
	case ICMP_REDIRECT:      return ("Redirect");
	case ICMP_TIME_EXCEEDED:
		return (code == ICMP_EXC_TTL ? "Time to live exceeded"
		                            : "Frag reassembly time exceeded");
	case ICMP_PARAMETERPROB: return ("Parameter problem");
	default:                 return ("Bad ICMP type");
	}
}

static void dump_ip_header(const struct ip *ip, const struct icmp *ic)
{
	const uint8_t *b = (const uint8_t *)ip;
	int            i, hl = ip->ip_hl << 2;
	char           src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];

	printf("IP Hdr Dump:\n ");
	for (i = 0; i < hl; i += 2)
		printf("%02x%02x ", b[i], b[i + 1]);
	printf("\nVr HL TOS  Len   ID Flg  off TTL Pro  cks      Src      Dst Data\n");
	inet_ntop(AF_INET, &ip->ip_src, src, sizeof(src));
	inet_ntop(AF_INET, &ip->ip_dst, dst, sizeof(dst));
	printf(" %1x  %1x  %02x %04x %04x   %1x %04x  %02x  %02x %04x %s  %s\n",
	       ip->ip_v, ip->ip_hl, ip->ip_tos, ntohs(ip->ip_len),
	       ntohs(ip->ip_id), (ntohs(ip->ip_off) & 0xe000) >> 13,
	       ntohs(ip->ip_off) & 0x1fff, ip->ip_ttl, ip->ip_p,
	       ntohs(ip->ip_sum), src, dst);
	printf("ICMP: type %u, code %u, size %u, id 0x%04x, seq 0x%04x\n", ic->icmp_type, ic->icmp_code, ntohs(ip->ip_len) - hl, ntohs(ic->icmp_id), ntohs(ic->icmp_seq));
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

static void print_stats(t_ping *p)
{
	long   loss = p->sent ? (p->sent - p->recv) * 100 / p->sent : 0;
	double avg, var;

	printf("--- %s ping statistics ---\n", p->host);
	printf("%ld packets transmitted, %ld packets received, %ld%% packet loss\n", p->sent, p->recv, loss);
	if (p->recv > 0) 
    {
		avg = p->rtt_sum / p->recv;
		var = p->rtt_sum2 / p->recv - avg * avg;
		printf("round-trip min/avg/max/stddev = %.3f/%.3f/%.3f/%.3f ms\n", p->rtt_min, avg, p->rtt_max, sqrt(var > 0 ? var : 0));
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
