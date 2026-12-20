#include "../include/ft_ping.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig)
{
	(void)sig;
	g_stop = 1;
}

//? En reseau, un checksum (somme de controle) sert a detecter si des donnees ont ete corrompues pendant la transmission.
//? La fn lit le tampon par mots de 16 bits, additionne, replie les retenues, inverse les bits, convertit en ordre reseau et retourne le resultat. 
/*
	Documentation du checksum officiel d'ICMP :
		1. Additionner tous les mots de 16 bits dans un compteur de 32 bits.
		2. Ajouter l'éventuel octet restant si la longueur est impaire.
		3. Replier la somme sur 16 bits en ajoutant les 16 bits de poids fort aux 16 bits de poids faible, jusqu'à ce que les bits de poids fort soient nuls.
		4. Retourner le complément à un (inversion de tous les bits) du résultat.
	Exemple : 
		- Avec les 4 octets : 08 00 00 00
		- Mots : 0x0800 + 0x0000 = 0x0800
		- Pas de retenue à replier.
		- ~0x0800 = 0xF7FF (// htons)
	buf == uint8_t pkt[PKTLEN] ==> donc chaque index de buf contient 1octet/8bits, assez pour contenir 0/255.
*/
/*
==========================================================================
	"p[0] << 8" : (<< : decale les bits de x places vers la gauche)
		0x12       = 00010010
		0x12 << 8  = 00010010 00000000 = 0x1200
==========================================================================
	"| p[1]" : (| : le "OU bit a bit" combine ces deux resultats)
		0x1200     = "00010010" 00000000
		0x0034     =  00000000 "00110100"
		----------------------------------------
		résultat   = "00010010 00110100" = 0x1234
==========================================================================
	"(sum & 0xffff) + (sum >> 16)" : garde les 16bits du bas. "&" est un ET bit a bit; 0xFFFF a ses 16 bits a 1.
	: decale les bits de 16 places vers la droite, ce qui recupere la partie haute.
		sum                  = 0x1FFFF
		partie basse         = 0xFFFF
		partie haute         = 0x0001
		basse + haute        = 0x10000
==========================================================================
	"(uint16_t)~sum" : Le "~" inverse chaque bit, 0 devient 1 et inversement
*/
static uint16_t checksum(void *buf, size_t len)
{
	uint32_t		sum = 0; //? 32bits expres pour accumuler les additions sans perdre les retenues si debordement (trucs binaire de con)
	const uint8_t	*p = buf;

	while (len > 1) 
    {
		//? lit les octets 2 par 2 et les interpretes comme un nombre de 16bits en recastant
		//? "p[0] << 8" passe le premier octet en poids fort et le second en poids faible
		sum += (uint16_t)((p[0] << 8) | p[1]);
		//? passe au 2 octets d'apres
		p += 2;
		len -= 2;
	}
	//? gere le dernier octet seul si nb impair
	if (len)
		sum += (uint16_t)(p[0] << 8);
	//? retenue circulaire (end-around carry), on va REPLIER les 16bits toleres et ceux qui debordent possiblement
	while (sum >> 16) //? while car apres une addition il est possible qu'on redeborde encore
		sum = (sum & 0xffff) + (sum >> 16);
	return(htons((uint16_t)~sum)); //? "~sum" inverse tous les bits
}

//? n'accepte pas les adresses IPv6 comme le ping d'inetutils 2.0
static int resolve(t_ping *data)
{
	struct addrinfo hints; //? struct remplie pour indiquer les resultats souhaitees
	struct addrinfo *res; //? interface generique entre ft_ping et getaddrinfo()

	ft_memset(&hints, 0, sizeof(hints));	
	hints.ai_family = AF_INET; //? famille d'adresse a resoudre : IPv4
	hints.ai_socktype = SOCK_RAW; //? type de socket et protocole associés : raw socket
	if (getaddrinfo(data->host, NULL, &hints, &res) != 0 || !res)
		return(-1);
	//? ai_addr devient la nvl dest utile pour sendto
	ft_memcpy(&data->dest, res->ai_addr, sizeof(data->dest));
	freeaddrinfo(res); //? libere les infos allouées mais reste tjr still recheable, pas nous mais la libc (==> essayer directement avec adresse ip valide pour tester)
	//? conversion de l'adresse binaire en txt printable
	inet_ntop(AF_INET, &data->dest.sin_addr, data->ip_str, sizeof(data->ip_str));
	return(0);
}

/*
	1. Creation du tampon pkt de PKTLEN octets.
	2. Mise a 0 + configure le msg ICMP de type ICMP_ECHO et code 0.
	3. Place l'id du prog et le num de seq dans l'en-tete, chacun converti en ordre reseau avec "htons()".
	4. Recupere l'heure d'envoi avec gettimeofday() et le stock dans la struct ic, pour calculer le RTT plus tard.
	5. Calcul la somme de controle du pkt avec checksum().
	6. incremente data->seq puis envoi le pkt avec sendto() (sur une socket IPv4 brute sans en-tete IP, le noyau l'ajoute lui-meme).
	7. Return -1 si echoue OU increment data->sent et return 0.
*/
static int send_echo(t_ping *data)
{
	uint8_t         pkt[PKTLEN];
	struct icmp    *ic = (struct icmp *)pkt; //? pointe le mm espace memoire que pkt
	struct timeval  tv;
	int             i;

	ft_memset(pkt, 0, sizeof(pkt));
	ic->icmp_type = ICMP_ECHO;
	ic->icmp_code = 0;
	ic->icmp_id = htons(data->id);
	ic->icmp_seq = htons(data->seq);
	gettimeofday(&tv, NULL);
	ft_memcpy(ic->icmp_data, &tv, sizeof(tv));
	for (i = sizeof(tv); i < DATALEN; i++) //! calcul pour le rtt mais heinn??
		ic->icmp_data[i] = (uint8_t)i;
	ic->icmp_cksum = 0; //? secu
	ic->icmp_cksum = checksum(pkt, sizeof(pkt)); //? pkt contient ici la configuration de notre pkt icmp 
	data->seq++;
	if (sendto(data->sock, pkt, sizeof(pkt), 0, (struct sockaddr *)&data->dest, sizeof(data->dest)) < 0) 
    {
		perror("ping: sending packet");
		return(-1); //? juste s'arrete mais ne renvoi rien dans ping_loop (reproduit le comportement de inetutils 2.0 comme ca)
	}
	data->sent++;
	return(0);
}

/*
	1. Verifier et decoder les en-tetes
	2. Si c'est une reponse ECHO REPLY :
		2.1 Verifie que l'id ICMP stocké dans la reponse est bien celui du processus (data->id) et aussi l'horodotage. return si soucis.
		2.2 Recupere l'horodotage , compare avec l'heure actuelle et calcul le RTT en millisecondes. met a jour rtt_min, rtt_max, rtt_sum et rtt_sum au carre.
		2.3 Puis affiche la taille du msg ICMP, l'adresse src, sqc, le TTL et le champs de reponse.
	3. Sinon :
*/

//? inet_ntop() = convertie une adresse ip du binaire au texte 
//? ntohs() = convertie un entier de 16bits de l'ordre des octets reseau vers l'ordre utilise par la machine ("network to host short")

static void handle_reply(t_ping *data, uint8_t *buf, ssize_t n)
{
	struct ip      *ip = (struct ip *)buf; //? on donne tout, mais il pointera que sur le debut du pkt, soit en-tete IPv4
	struct icmp    *ic; //? requete icmp (en-tete ICMP + payload)
	struct timeval  now, sent;
	char            from[INET_ADDRSTRLEN];
	int             hl, len; //? len de l'en-tete ip | len du msg icmp (en tete icmp comprise)
	double          rtt;

	//? ssize_t pas size_t car n peut valoir -1
	if (n < (ssize_t)sizeof(struct ip)) //? total doit > len en-tete IPv4
		return;
	hl = ip->ip_hl << 2; //? ip_hl (IHL) donne la longueur en 32bits(5x4octets car 32/8=4). ici decaler de 2 (<< 2) revient a multiplier par 4. 5x4octets par grp = 20octets (ce qu'on cherche pour lire/exploiter le res)
	if (n < hl + ICMP_MINLEN) //? doit contenir aussi la taille de l'en-tete icmp complet
		return;
	len = (int)n - hl; //? n doit > en-tete icmp + msg icmp
	ic = (struct icmp *)(buf + hl); //? on donne a la struct ic l'en-tete icmp + msg icmp, soit buf + on avance jusqu'a la fin de hl
	inet_ntop(AF_INET, &ip->ip_src, from, sizeof(from)); //? convertie l'adresse source de l'IPv4 stocké en binaire non lisible en txt
	if (ic->icmp_type == ICMP_ECHOREPLY)
    {
		if (ntohs(ic->icmp_id) != data->id || len < ICMP_MINLEN + (int)sizeof(sent))
			return; //? quitte pour ne pas lire au dela 
		gettimeofday(&now, NULL);
		ft_memcpy(&sent, ic->icmp_data, sizeof(sent));
		rtt = (now.tv_sec - sent.tv_sec) * 1000.0 + (now.tv_usec - sent.tv_usec) / 1000.0;
		data->recv++;
		if (data->recv == 1 || rtt < data->rtt_min) 
            data->rtt_min = rtt;
		if (data->recv == 1 || rtt > data->rtt_max) 
            data->rtt_max = rtt;
		data->rtt_sum += rtt;
		data->rtt_sum2 += rtt * rtt;
		printf("%d bytes from %s: icmp_seq=%u ttl=%d time=%.3f ms\n", len, from, ntohs(ic->icmp_seq), ip->ip_ttl, rtt);
	}
    else
    {
		struct ip   *oip = (struct ip *)ic->icmp_data; //? en-tete ipv4 d'origine
		struct icmp *oic; //? requete icmp d'origine
		int          ohl; //? len de l'en-tete ipv4 d'origine

		if (len < ICMP_MINLEN + (int)sizeof(struct ip)) //? assez de donnee pour contenir au moins l'en-tete icmp exterieur et l'en-tete ipv4 d'origine ?
			return; //? quitte pour ne pas lire au dela 
		ohl = oip->ip_hl << 2; //?/
		if (len < ICMP_MINLEN + ohl + ICMP_MINLEN || oip->ip_p != IPPROTO_ICMP) //? est ce que len < taille en-tete de l'erreur icmp exterieure + taille en-tete ipv4 d'origine + taille en-tete icmp d'origine || bon protocole ?
			return; //? quitte pour ne pas lire au dela 
		oic = (struct icmp *)((uint8_t *)oip + ohl); //? pointe vers le debut du pkt (oip) et avance/pointe juste apres ohl (taille de l'en-tete ipv4)
		if (oic->icmp_type != ICMP_ECHO || ntohs(oic->icmp_id) != data->id)
			return;
		printf("%d bytes from %s: %s\n", len, from, icmp_err_str(ic->icmp_type, ic->icmp_code));
		if (data->opt_verbose)
			dump_ip_header(oip, oic);
	}
}

/*
	1. Preparation de la gestion du signal SIGINT avec la logique de "sigset_t block".
	2. Initialisation de l'echeance : avec "clock_gettime(CLOCK_MONOTONIC, &next)".
	3. Envoi du pkt s'il le faut : avec "send_echo(data)".
	4. Att une reponse ou l'echeance : avec "pselect(data->sock + 1, &rfds, NULL, NULL, &wait, &orig)"".
	5. Interpreter le resultat de pselect : avec "res"
		- 1) soit en quittant proprement a cause d'un signal.
		- 2) soit en recevant le pkt via "recv(data->sock, buf, sizeof(buf), 0)" puis en le lisant avec "handle_reply(data, buf, n)".
	6. Restaurer le masque des signaux : avec "sigprocmask(SIG_SETMASK, &orig, NULL)".
*/
static int ping_loop(t_ping *data)
{
	sigset_t        block; //? contient les signaux qu'on veut bloquer temporairement, ici SIGINT
	sigset_t		orig; //? masque de signaux initial, sauvegardé pour pouvoir les restaurer. pselect utilise ce masque pendant son attente permettant de recevoir SIGINT 
	fd_set          rfds; //? ensemble de descripteurs surveilles par pselect. on y place data->sock
	struct timespec next, now, wait; //? h prevu pour le prochain envoi | h actuelle | duree max d'attente donne a pselect calcule jusqu'a next
	uint8_t         buf[1500];
	ssize_t         n;
	int             res;

	sigemptyset(&block); //? initialise block comme un ensemble vide par secu
	sigaddset(&block, SIGINT); //? on ajoute SIGINT
	sigprocmask(SIG_BLOCK, &block, &orig); //? bloque SIGINT et sauvegarde dans orig le masque precedent avec SIGINT
	clock_gettime(CLOCK_MONOTONIC, &next);
	while (!g_stop)
    {
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec > next.tv_sec || (now.tv_sec == next.tv_sec && now.tv_nsec >= next.tv_nsec)) //? verifie si now a atteint ou depassé next pour send ou pas
        {
			send_echo(data);
			next.tv_sec += 1; //? refixe l'echeance du prochain envoi
			continue; //? retourne au debut de la boucle ou now est recalculé 1/ pour ne pas repeter la meme ligne 2/ si depassement le code on doit re verifier si now >= next av de calculer wait 
		}
		//? calcul la diff entre now et next ==> duree d'attente restante 
		wait.tv_sec = next.tv_sec - now.tv_sec;
		wait.tv_nsec = next.tv_nsec - now.tv_nsec;
		//? reajuste si besoin car le res de la soustraction des nanosecondes peut etre negatif
		if (wait.tv_nsec < 0) 
        {
			wait.tv_sec--;
			wait.tv_nsec += 1000000000L; //? on enleve 1s a tv_sec et on le rajoute donc a tv_nsec pour equilibrer
		}
		FD_ZERO(&rfds);
		FD_SET(data->sock, &rfds);
		//? dans le cas ou errno == -1, pselect retablit le signal SIGINT stocké dans &orig pendant l'attente, puis SIGINT agit, met g_stop a 1, et fait sortir interrompt le prog proprement
		res = pselect(data->sock + 1, &rfds, NULL, NULL, &wait, &orig); //? pselect n'applique &orig que pendant son attente
		if (res == -1)
        {
			if (errno == EINTR) //? == interrompu par un autre signal (//SIGINT)
				continue; //? reevalue g_stop status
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
	return(0);
}


static void multiple_host(char **argv, int optind, int opt_verbose, uint16_t id)
{
	while (argv[optind])
	{
		t_ping data;

		ft_memset(&data, 0, sizeof(data));
		data.host = argv[optind];
		if (resolve(&data) < 0)
		{
			fprintf(stderr, "ping: unknown host\n");
			return;
		}
		printf("PING %s (%s): %d data bytes", data.host, data.ip_str, DATALEN);
		if (opt_verbose)
			printf(", id 0x%04x = %u", id, id); 
		printf("\n");
		printf("--- %s ping statistics ---\n", data.host);
		printf("1 packets transmitted, 0 packets received, 100%% packet loss\n");
		optind++;
	}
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
			return(0);
		}
	}
	while ((opt = getopt(argc, argv, "v")) != -1) 
    {
		// printf("opt=%c|optind=%d\n", optopt, optind);
		if (opt == 'v')
			data.opt_verbose = 1;
		else 
        {
			fprintf(stderr, "ping: invalid option -- '%c'\n", optopt);
			usage_error();
		}
	}
	// printf("optind=%d(after while)\n", optind);
	//? opt reorganise les options pour les mettre avant les arguments (== pete sa mere)
	if (optind >= argc) 
    {
		fprintf(stderr, "ping: missing host operand\n");
		usage_error();
	}
	
	data.host = argv[optind];
	// printf("argv[optind]=%s\n", argv[optind]);
	// printf("argv[optind + 1]==%s\n", argv[optind + 1]);
	if (resolve(&data) < 0) 
    {
		fprintf(stderr, "ping: unknown host\n");
		return(1);
	}
	data.sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (data.sock < 0) 
    {
		fprintf(stderr, "ping: Lacking privilege for icmp socket.\n");
		return(1);
	}
	data.id = getpid() & 0xffff; //? & 0xffff conserve seulement les 16 bits de poids faible du PID. 0xffff correspond à seize bits à 1. C’est adapté parce que p.id est un uint16_t et que le champ identifiant ICMP fait 16 bits. Cet identifiant sert ensuite à reconnaître les réponses qui correspondent aux requêtes envoyées par ce processus. Le masque est explicite, mais comme p.id est déjà un uint16_t, l’affectation tronquerait de toute façon les bits au-delà de 16. Dans send_echo, htons(p->id) convertit ensuite l’identifiant en ordre d’octets réseau pour le paquet.
	ft_memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sigint;
	sigaction(SIGINT, &sa, NULL);
	printf("PING %s (%s): %d data bytes", data.host, data.ip_str, DATALEN);
	if (data.opt_verbose)
		printf(", id 0x%04x = %u", data.id, data.id); 
	printf("\n");
	ping_loop(&data);
	print_stats(&data);
	if (argv[optind + 1])
		multiple_host(argv, optind + 1, data.opt_verbose, data.id);
	close(data.sock);
	return(data.recv > 0 ? 0 : 1);
}

//? Ping teste si une machine est joignable et mesure le temps aller-retour (RTT). 
//? Il envoie une requête ICMP Echo Request ; si la destination la reçoit et accepte d’y répondre, 
//? elle renvoie une réponse ICMP Echo Reply

//+ Utile pour tester :
//+ sudo unshare --net ./ft_ping 198.51.100.1 (test sur un espace reseau isole sans route vers l'exterieur)

//*TODOLIST:
//- reviser dump_ip_header(), ping_stats()

// - reviser ping_stats() //!!!!!!

//- c'est quoi le ttl deja frr ?
//- revoir ou se situe le protocole icmp dans les couches reseaux tt ca



//! -  Foutre ping stats dans une boucle si plusieurs args pour gerer ce cas ? : 
/*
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

// - modifier le ttl avec setsockopt() pour tester des cas ?