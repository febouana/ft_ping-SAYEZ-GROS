#include "../include/ft_ping.h"

void usage_error(void)
{
	fprintf(stderr, "Try 'ping -?' for more information.\n");
	exit(64);
}

// sudo ./ft_ping '-?'
// sudo ./ft_ping --help
void print_help(void)
{
	printf("Usage: ft_ping [OPTION...] HOST ...\n");
	printf("Send ICMP ECHO_REQUEST packets to network hosts.\n\n");
	printf(" Options:\n");
	printf("  -v, --verbose              verbose output\n");
	printf("  -?, --help                 give this help list\n\n");
}

//? les sprintf sont la pour gerer les codes/types inconnus 
const char *icmp_err_str(int type, int code)
{
	static char buf[64];

	switch (type) 
	{
	case ICMP_DEST_UNREACH: //? destination inaccessible
		switch (code) 
		{
		case ICMP_NET_UNREACH:    return("Destination Net Unreachable");
		case ICMP_HOST_UNREACH:   return("Destination Host Unreachable");
		case ICMP_PROT_UNREACH:   return("Destination Protocol Unreachable");
		case ICMP_PORT_UNREACH:   return("Destination Port Unreachable");
		case ICMP_FRAG_NEEDED:    return("Fragmentation needed and DF set");
		case ICMP_SR_FAILED:      return("Source Route Failed");
		case ICMP_NET_UNKNOWN:    return("Network Unknown");
		case ICMP_HOST_UNKNOWN:   return("Host Unknown");
		case ICMP_HOST_ISOLATED:  return("Source Host Isolated");
		case ICMP_NET_ANO:        return("Destination Network Prohibited");
		case ICMP_HOST_ANO:       return("Destination Host Prohibited");
		case ICMP_NET_UNR_TOS:    return("Destination Net Unreachable for Type of Service");
		case ICMP_HOST_UNR_TOS:   return("Destination Host Unreachable for Type of Service");
		case ICMP_PKT_FILTERED:   return("Packet filtered");
		case ICMP_PREC_VIOLATION: return("Precedence Violation");
		case ICMP_PREC_CUTOFF:    return("Precedence Cutoff");
		}
		snprintf(buf, sizeof(buf), "Dest Unreachable, Bad Code: %d", code);
		return(buf);
	case ICMP_SOURCE_QUENCH: //? demande de ralentissement
		return("Source Quench");
	case ICMP_REDIRECT: //? redirection
		switch (code) 
		{
		case ICMP_REDIR_NET:     return("Redirect Network");
		case ICMP_REDIR_HOST:    return("Redirect Host");
		case ICMP_REDIR_NETTOS:  return("Redirect Type of Service and Network");
		case ICMP_REDIR_HOSTTOS: return("Redirect Type of Service and Host");
		}
		snprintf(buf, sizeof(buf), "Redirect, Bad Code: %d", code);
		return(buf);
	case ICMP_TIME_EXCEEDED: //? delai depasse
		if (code == ICMP_EXC_TTL)
			return("Time to live exceeded");
		if (code == ICMP_EXC_FRAGTIME)
			return("Frag reassembly time exceeded");
		snprintf(buf, sizeof(buf), "Time exceeded, Bad Code: %d", code);
		return(buf);
	case ICMP_PARAMETERPROB: //? probleme dans 'en-tete IP
		return("Parameter problem");
	}
	snprintf(buf, sizeof(buf), "Bad ICMP type: %d", type);
	return(buf);
}

void dump_ip_header(const struct ip *ip, const struct icmp *ic)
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
	printf(" %1x  %1x  %02x %04x %04x   %1x %04x  %02x  %02x %04x %s  %s\n", ip->ip_v, ip->ip_hl, ip->ip_tos, ntohs(ip->ip_len), ntohs(ip->ip_id), (ntohs(ip->ip_off) & 0xe000) >> 13, ntohs(ip->ip_off) & 0x1fff, ip->ip_ttl, ip->ip_p, ntohs(ip->ip_sum), src, dst);
	printf("ICMP: type %u, code %u, size %u, id 0x%04x, seq 0x%04x\n", ic->icmp_type, ic->icmp_code, ntohs(ip->ip_len) - hl, ntohs(ic->icmp_id), ntohs(ic->icmp_seq));
}

void print_stats(t_ping *p)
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
