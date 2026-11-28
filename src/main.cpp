// fdcx-dcrelay
// Copyright (c) 2026 FearDC Team
// Distributed under the MIT software license, see the accompanying file LICENSE.
// joins two tls connections that send same one-time token and passes a few kilobytes between them
// two FearDC clients that can not connect to each other tell their fdcx addresses through it
// nothing is stored: tokens and addresses live only in memory while a tunnel runs, ip addresses only for limits

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#ifdef _WIN32
	#include <winsock2.h>
	#include <ws2tcpip.h>

	typedef SOCKET sock_t;
	typedef WSAPOLLFD poll_t;
	static const sock_t BAD_SOCK = INVALID_SOCKET;

	static int sock_poll(poll_t *fds, size_t count, int ms) { return WSAPoll(fds, (ULONG)count, ms); }
	static void sock_close(sock_t s) { closesocket(s); }

	static void sock_nonblock(sock_t s)
	{
		u_long on = 1;
		ioctlsocket(s, FIONBIO, &on);
	}
#else
	#include <arpa/inet.h>
	#include <fcntl.h>
	#include <netinet/in.h>
	#include <netinet/tcp.h>
	#include <cerrno>
	#include <poll.h>
	#include <sys/resource.h>
	#include <sys/socket.h>
	#include <unistd.h>

	typedef int sock_t;
	typedef struct pollfd poll_t;
	static const sock_t BAD_SOCK = -1;

	static int sock_poll(poll_t *fds, size_t count, int ms) { return poll(fds, (nfds_t)count, ms); }
	static void sock_close(sock_t s) { close(s); }

	static void sock_nonblock(sock_t s)
	{
		fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
	}
#endif

using std::string;

namespace {

const char *VERSION = "1.0.1";
const size_t MAX_CONNS = 4000; // all connections at once, less when system gives fewer file handles
const size_t SPARE_FILES = 64; // handles for listener, log, openssl and system besides connections
const int MAX_PER_IP = 16; // connections of one address at once, ipv6 /64 counts as one address
const int MAX_PER_NET = 64; // connections of one ipv6 /48 at once, a provider gives one customer at most that much
const int MAX_PER_WIDE4 = 64; // connections of one ipv4 /24 at once, a few servers rented in one network can not fill all
const int MAX_PER_WIDE6 = 256; // connections of one ipv6 /32 at once, same for many /48 of one provider
const int NEW_PER_MIN = 120; // new connections of one address in a minute
const int NEW_PER_NET_MIN = 480; // new connections of one ipv6 /48 in a minute, each tls handshake costs cpu
const int HELLO_SEC = 10; // tls handshake and token line
const int WAIT_SEC = 30; // other side has this long to come
const int TUNNEL_SEC = 30; // joined tunnel lives this long
const size_t MAX_TUNNEL_BYTES = 16384; // each direction, handshake and address need far less
const size_t MAX_LINE = 64; // token line
const size_t TOKEN_LEN = 32; // hex
const char *TOKEN_CMD = "$FDCXR ";
const char *JOINED = "$FDCXR|"; // both sides get this when tunnel is ready
const int STATS_SEC = 3600;

enum class State { Hello, Wait, Joined };

struct Conn {
	sock_t sock = BAD_SOCK;
	SSL *ssl = nullptr;
	State state = State::Hello;
	string ip, net, wide, token, in, out; // ip, net and wide are keys of limits, net is empty for ipv4
	Conn *peer = nullptr;
	int64_t deadline = 0;
	size_t passed = 0; // bytes this side sent into tunnel
	bool wantWrite = false;
	bool writeWaitsRead = false; // tls write needs data from other side first, socket being writable does not help
	bool closeAfterFlush = false;
	bool dead = false;
};

struct Stats {
	uint64_t joined = 0, unmatched = 0, refused = 0, bad = 0, full = 0; // full: system had no file handle for a new connection
};

volatile sig_atomic_t gStop = 0;
size_t gMaxConns = MAX_CONNS;
int64_t gListenAgain = 0; // listener is left out of poll until this second, waiting connection would wake it at once
std::vector<std::unique_ptr<Conn>> gConns;
std::unordered_map<string, Conn*> gWaiting; // token of first side
std::map<string, int> gActive; // connections of each address now
std::map<string, int> gNet; // connections of each ipv6 /48 now
std::map<string, int> gWide; // connections of each ipv4 /24 and ipv6 /32 now
std::map<string, int> gRecent; // new connections of each address in this minute
std::map<string, int> gRecentNet; // new connections of each ipv6 /48 in this minute
Stats gStats;

int64_t Now()
{
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

void OnSignal(int)
{
	gStop = 1;
}

string Base32(const unsigned char *data, size_t size)
{
	static const char *ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	string out;
	unsigned int acc = 0;
	int bits = 0;

	for (size_t pos = 0; pos < size; pos++) {
		acc = (acc << 8) | data[pos];
		bits += 8;

		while (bits >= 5) {
			bits -= 5;
			out.push_back(ABC[(acc >> bits) & 31]);
		}
	}

	if (bits > 0)
		out.push_back(ABC[(acc << (5 - bits)) & 31]);

	return out;
}

// SHA256/<base32> of certificate, same form as keyprint of adc and nmdc hub addresses
string Keyprint(const string &certFile)
{
	FILE *file = fopen(certFile.c_str(), "r");

	if (!file)
		return "";

	X509 *cert = PEM_read_X509(file, nullptr, nullptr, nullptr);
	fclose(file);

	if (!cert)
		return "";

	unsigned char *der = nullptr;
	int size = i2d_X509(cert, &der);
	X509_free(cert);

	if (size <= 0)
		return "";

	unsigned char hash[EVP_MAX_MD_SIZE];
	unsigned int hashSize = 0;
	EVP_Digest(der, (size_t)size, hash, &hashSize, EVP_sha256(), nullptr);
	OPENSSL_free(der);
	return "SHA256/" + Base32(hash, hashSize);
}

bool ValidToken(const string &token)
{
	if (token.size() != TOKEN_LEN)
		return false;

	for (char ch: token) {
		if (!(((ch >= '0') && (ch <= '9')) || ((ch >= 'a') && (ch <= 'f'))))
			return false;
	}

	return true;
}

// ipv4 address and its /24 as limit keys
void Ipv4Keys(const unsigned char *four, string &ip, string &wide)
{
	char text[INET_ADDRSTRLEN] = {0};
	unsigned char range[4] = {four[0], four[1], four[2], 0};
	inet_ntop(AF_INET, (void*)four, text, sizeof(text));
	ip = text;
	inet_ntop(AF_INET, (void*)range, text, sizeof(text));
	wide = string(text) + "/24";
}

// keys of limits: ip is ipv4 address or ipv6 /64 that one connection gets, net is ipv6 /48 of one customer, empty for ipv4,
// wide is ipv4 /24 or ipv6 /32 of one network or provider
void AddrKeys(const sockaddr_storage &addr, string &ip, string &net, string &wide)
{
	static const unsigned char MAPPED[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
	char text[INET6_ADDRSTRLEN] = {0};
	ip.clear();
	net.clear();
	wide.clear();

	if (addr.ss_family == AF_INET6) {
		in6_addr six = ((const sockaddr_in6*)&addr)->sin6_addr;

		if (memcmp(six.s6_addr, MAPPED, sizeof(MAPPED)) == 0) { // ipv4 on dual stack socket
			Ipv4Keys(&six.s6_addr[12], ip, wide);
			return;
		}

		memset(&six.s6_addr[8], 0, 8);
		inet_ntop(AF_INET6, (void*)&six, text, sizeof(text));
		ip = text;
		memset(&six.s6_addr[6], 0, 2);
		inet_ntop(AF_INET6, (void*)&six, text, sizeof(text));
		net = text;
		memset(&six.s6_addr[4], 0, 2);
		inet_ntop(AF_INET6, (void*)&six, text, sizeof(text));
		wide = string(text) + "/32";
	} else if (addr.ss_family == AF_INET) {
		Ipv4Keys((const unsigned char*)&((const sockaddr_in*)&addr)->sin_addr, ip, wide);
	}
}

void Flush(Conn *conn);

void Kill(Conn *conn)
{
	if (conn->dead)
		return;

	conn->dead = true;

	if (conn->state == State::Wait) {
		auto it = gWaiting.find(conn->token);

		if ((it != gWaiting.end()) && (it->second == conn))
			gWaiting.erase(it);
	}

	if (--gActive[conn->ip] <= 0)
		gActive.erase(conn->ip);

	if (!conn->net.empty() && (--gNet[conn->net] <= 0))
		gNet.erase(conn->net);

	if (!conn->wide.empty() && (--gWide[conn->wide] <= 0))
		gWide.erase(conn->wide);

	if (conn->ssl) {
		ERR_clear_error();
		SSL_shutdown(conn->ssl); // note: one try, socket is non-blocking
		SSL_free(conn->ssl);
		conn->ssl = nullptr;
	}

	sock_close(conn->sock);
	conn->sock = BAD_SOCK;

	// note: other side still gets what is on its way, then it closes too
	if (conn->peer) {
		Conn *peer = conn->peer;
		peer->peer = nullptr;
		conn->peer = nullptr;
		peer->closeAfterFlush = true;
		Flush(peer);
	}
}

void Flush(Conn *conn)
{
	while (!conn->dead && !conn->out.empty()) {
		ERR_clear_error(); // note: SSL_get_error needs an empty queue
		int sent = SSL_write(conn->ssl, conn->out.data(), (int)conn->out.size());

		if (sent > 0) {
			conn->out.erase(0, (size_t)sent);
			continue;
		}

		int err = SSL_get_error(conn->ssl, sent);

		if (err == SSL_ERROR_WANT_WRITE) {
			conn->wantWrite = true;
			return;
		}

		if (err == SSL_ERROR_WANT_READ) {
			conn->writeWaitsRead = true;
			return;
		}

		Kill(conn);
		return;
	}

	if (!conn->dead && conn->out.empty() && conn->closeAfterFlush)
		Kill(conn);
}

void Join(Conn *first, Conn *second)
{
	first->peer = second;
	second->peer = first;
	first->state = State::Joined;
	second->state = State::Joined;
	first->deadline = second->deadline = Now() + TUNNEL_SEC;
	first->out.append(JOINED);
	second->out.append(JOINED);
	gStats.joined++;
}

void Forward(Conn *conn, const char *data, size_t size)
{
	conn->passed += size;

	if (conn->passed > MAX_TUNNEL_BYTES) { // note: tunnel is only for addresses, never for files
		Kill(conn);
		return;
	}

	if (conn->peer)
		conn->peer->out.append(data, size);
}

void OnData(Conn *conn, const char *data, size_t size)
{
	if (conn->state == State::Joined) {
		Forward(conn, data, size);
		return;
	}

	if (conn->state == State::Wait) { // note: nothing is sent before tunnel is ready
		gStats.bad++;
		Kill(conn);
		return;
	}

	conn->in.append(data, size);
	size_t end = conn->in.find('|');

	if (end == string::npos) {
		if (conn->in.size() > MAX_LINE) {
			gStats.bad++;
			Kill(conn);
		}

		return;
	}

	const size_t head = strlen(TOKEN_CMD);

	if ((end > MAX_LINE) || (conn->in.compare(0, head, TOKEN_CMD) != 0) || !ValidToken(conn->in.substr(head, end - head))) {
		gStats.bad++;
		Kill(conn);
		return;
	}

	conn->token = conn->in.substr(head, end - head);
	string rest = conn->in.substr(end + 1);
	conn->in.clear();
	auto it = gWaiting.find(conn->token);

	if (it == gWaiting.end()) {
		if (!rest.empty()) {
			gStats.bad++;
			Kill(conn);
			return;
		}

		conn->state = State::Wait;
		conn->deadline = Now() + WAIT_SEC;
		gWaiting[conn->token] = conn;
		return;
	}

	Conn *first = it->second;
	gWaiting.erase(it);
	Join(first, conn);

	if (!rest.empty())
		Forward(conn, rest.data(), rest.size());

	Flush(first);
}

void Step(Conn *conn)
{
	if (conn->dead)
		return;

	conn->wantWrite = false;
	conn->writeWaitsRead = false; // note: write is tried again below after reading

	if (!SSL_is_init_finished(conn->ssl)) {
		ERR_clear_error();
		int done = SSL_do_handshake(conn->ssl);

		if (done != 1) {
			int err = SSL_get_error(conn->ssl, done);

			if (err == SSL_ERROR_WANT_WRITE)
				conn->wantWrite = true;
			else if (err != SSL_ERROR_WANT_READ)
				Kill(conn);

			return;
		}
	}

	char buf[4096];

	while (!conn->dead) {
		ERR_clear_error();
		int got = SSL_read(conn->ssl, buf, sizeof(buf));

		if (got > 0) {
			OnData(conn, buf, (size_t)got);
			continue;
		}

		int err = SSL_get_error(conn->ssl, got);

		if (err == SSL_ERROR_WANT_READ)
			break;

		if (err == SSL_ERROR_WANT_WRITE) {
			conn->wantWrite = true;
			break;
		}

		Kill(conn); // note: closed by other side or broken
		return;
	}

	if (conn->dead)
		return;

	Flush(conn);

	if (conn->peer)
		Flush(conn->peer);
}

void Accept(sock_t listener, SSL_CTX *ctx)
{
	for (;;) {
		sockaddr_storage addr;
		socklen_t size = sizeof(addr);
		sock_t sock = accept(listener, (sockaddr*)&addr, &size);

		if (sock == BAD_SOCK) {
#ifndef _WIN32
			// note: connection stays in queue, listener would be readable at once again
			if ((errno == EMFILE) || (errno == ENFILE) || (errno == ENOBUFS) || (errno == ENOMEM)) {
				gStats.full++;
				gListenAgain = Now() + 1;
			}
#endif
			return;
		}

		string ip, net, wide;
		AddrKeys(addr, ip, net, wide);
		auto count = [](const std::map<string, int> &list, const string &key) { auto it = list.find(key); return (it == list.end()) ? 0 : it->second; };
		const int maxWide = net.empty() ? MAX_PER_WIDE4 : MAX_PER_WIDE6;

		if ((gConns.size() >= gMaxConns) || (count(gActive, ip) >= MAX_PER_IP) || (count(gRecent, ip) >= NEW_PER_MIN) ||
			(!net.empty() && ((count(gNet, net) >= MAX_PER_NET) || (count(gRecentNet, net) >= NEW_PER_NET_MIN))) || (!wide.empty() && (count(gWide, wide) >= maxWide))) {
			gStats.refused++;
			sock_close(sock);
			continue;
		}

		gRecent[ip]++;
		gActive[ip]++;

		if (!net.empty()) {
			gNet[net]++;
			gRecentNet[net]++;
		}

		if (!wide.empty())
			gWide[wide]++;

		sock_nonblock(sock);
		int on = 1;
		setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char*)&on, sizeof(on));

		std::unique_ptr<Conn> conn(new Conn());
		conn->sock = sock;
		conn->ip = ip;
		conn->net = net;
		conn->wide = wide;
		conn->deadline = Now() + HELLO_SEC;
		conn->ssl = SSL_new(ctx);

		if (!conn->ssl) { // note: no memory, kill gives counts and socket back
			gStats.refused++;
			Kill(conn.get());
			continue;
		}

		SSL_set_fd(conn->ssl, (int)sock);
		SSL_set_accept_state(conn->ssl);
		gConns.push_back(std::move(conn));
	}
}

sock_t ListenOn(const sockaddr_storage &addr, socklen_t size)
{
	sock_t sock = socket(addr.ss_family, SOCK_STREAM, IPPROTO_TCP);

	if (sock == BAD_SOCK)
		return BAD_SOCK;

	int on = 1, off = 0;
	setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof(on));

	if (addr.ss_family == AF_INET6)
		setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&off, sizeof(off)); // note: ipv4 comes on same socket

	if ((bind(sock, (const sockaddr*)&addr, size) != 0) || (listen(sock, 128) != 0)) {
		sock_close(sock);
		return BAD_SOCK;
	}

	sock_nonblock(sock);
	return sock;
}

// ipv6 address takes ipv4 too, ipv4 address only ipv4, default :: falls back to ipv4 on box without ipv6
sock_t Listen(const string &bindAddr, int port)
{
	sockaddr_storage addr;
	memset(&addr, 0, sizeof(addr));
	sockaddr_in6 *six = (sockaddr_in6*)&addr;
	sockaddr_in *four = (sockaddr_in*)&addr;

	if (inet_pton(AF_INET6, bindAddr.c_str(), &six->sin6_addr) == 1) {
		six->sin6_family = AF_INET6;
		six->sin6_port = htons((uint16_t)port);
		sock_t sock = ListenOn(addr, sizeof(sockaddr_in6));

		if ((sock != BAD_SOCK) || (bindAddr != "::"))
			return sock;

		memset(&addr, 0, sizeof(addr));
		four->sin_family = AF_INET;
		four->sin_port = htons((uint16_t)port);
		four->sin_addr.s_addr = htonl(INADDR_ANY);
		return ListenOn(addr, sizeof(sockaddr_in));
	}

	if (inet_pton(AF_INET, bindAddr.c_str(), &four->sin_addr) == 1) {
		four->sin_family = AF_INET;
		four->sin_port = htons((uint16_t)port);
		return ListenOn(addr, sizeof(sockaddr_in));
	}

	return BAD_SOCK;
}

// connections need file handles, default soft limit of a service is often 1024
void RaiseFileLimit()
{
#ifndef _WIN32
	const rlim_t want = (rlim_t)(MAX_CONNS + SPARE_FILES);
	rlimit lim;

	if (getrlimit(RLIMIT_NOFILE, &lim) != 0)
		return;

	if (lim.rlim_cur < want) {
		rlimit raised = lim;
		raised.rlim_cur = ((lim.rlim_max == RLIM_INFINITY) || (lim.rlim_max >= want)) ? want : lim.rlim_max;

		if (setrlimit(RLIMIT_NOFILE, &raised) == 0)
			lim = raised;
	}

	if (lim.rlim_cur < want) {
		gMaxConns = (lim.rlim_cur > (rlim_t)(SPARE_FILES * 2)) ? (size_t)(lim.rlim_cur - SPARE_FILES) : SPARE_FILES;
		printf("File handle limit is %llu, at most %zu connections\n", (unsigned long long)lim.rlim_cur, gMaxConns);
	}
#endif
}

void Usage()
{
	printf("fdcx-dcrelay %s\n\n", VERSION);
	printf("  -p <port>     listen port, default 4130\n");
	printf("  -b <address>  listen address, default :: (ipv6 and ipv4), ipv4 address only ipv4\n");
	printf("  -c <file>     certificate, pem\n");
	printf("  -k <file>     private key, pem\n");
	printf("  --keyprint    show keyprint of certificate for FearDC and stop\n");
}

} // namespace

int main(int argc, char **argv)
{
	int port = 4130;
	string bindAddr("::"), certFile, keyFile;
	bool showKeyprint = false;

	for (int pos = 1; pos < argc; pos++) {
		string arg(argv[pos]);

		if ((arg == "-p") && (pos + 1 < argc))
			port = atoi(argv[++pos]);
		else if ((arg == "-b") && (pos + 1 < argc))
			bindAddr = argv[++pos];
		else if ((arg == "-c") && (pos + 1 < argc))
			certFile = argv[++pos];
		else if ((arg == "-k") && (pos + 1 < argc))
			keyFile = argv[++pos];
		else if (arg == "--keyprint")
			showKeyprint = true;
		else {
			Usage();
			return 1;
		}
	}

	if (certFile.empty() || (!showKeyprint && keyFile.empty()) || (port <= 0) || (port > 65535)) {
		Usage();
		return 1;
	}

	string keyprint = Keyprint(certFile);

	if (keyprint.empty()) {
		fprintf(stderr, "Certificate can not be read: %s\n", certFile.c_str());
		return 1;
	}

	if (showKeyprint) {
		printf("%s\n", keyprint.c_str());
		return 0;
	}

#ifdef _WIN32
	WSADATA wsa;
	WSAStartup(MAKEWORD(2, 2), &wsa);
#else
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, OnSignal);
#endif
	signal(SIGINT, OnSignal);

	SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET); // note: each connection is new and short, nothing about it is kept
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_num_tickets(ctx, 0);

	if ((SSL_CTX_use_certificate_file(ctx, certFile.c_str(), SSL_FILETYPE_PEM) != 1) || (SSL_CTX_use_PrivateKey_file(ctx, keyFile.c_str(), SSL_FILETYPE_PEM) != 1) ||
		(SSL_CTX_check_private_key(ctx) != 1)) {
		fprintf(stderr, "Certificate or key can not be used: %s %s\n", certFile.c_str(), keyFile.c_str());
		return 1;
	}

	sock_t listener = Listen(bindAddr, port);

	if (listener == BAD_SOCK) {
		fprintf(stderr, "Can not listen on [%s]:%d\n", bindAddr.c_str(), port);
		return 1;
	}

	printf("fdcx-dcrelay %s listens on [%s]:%d, keyprint %s\n", VERSION, bindAddr.c_str(), port, keyprint.c_str());
	RaiseFileLimit();
	fflush(stdout);

	int64_t minuteAt = Now(), statsAt = Now();
	std::vector<poll_t> fds;
	std::vector<Conn*> owners;

	while (!gStop) {
		fds.clear();
		owners.clear();
		poll_t lis;
		memset(&lis, 0, sizeof(lis));
		lis.fd = listener;
		lis.events = (Now() >= gListenAgain) ? POLLIN : 0;
		fds.push_back(lis);
		owners.push_back(nullptr);

		for (auto &conn: gConns) {
			poll_t one;
			memset(&one, 0, sizeof(one));
			one.fd = conn->sock;
			one.events = POLLIN;

			if (conn->wantWrite || (!conn->out.empty() && !conn->writeWaitsRead))
				one.events |= POLLOUT;

			fds.push_back(one);
			owners.push_back(conn.get());
		}

		int ready = sock_poll(fds.data(), fds.size(), 1000);

		if (ready > 0) {
			for (size_t pos = 1; pos < fds.size(); pos++) {
				if (fds[pos].revents)
					Step(owners[pos]);
			}

			if (fds[0].revents & POLLIN)
				Accept(listener, ctx);
		}

		int64_t now = Now();

		for (auto &conn: gConns) {
			if (!conn->dead && (now >= conn->deadline)) {
				if (conn->state == State::Wait)
					gStats.unmatched++;

				Kill(conn.get());
			}
		}

		gConns.erase(std::remove_if(gConns.begin(), gConns.end(), [](const std::unique_ptr<Conn> &conn) { return conn->dead; }), gConns.end()); // note: one pass, also with thousands of dead

		if (now - minuteAt >= 60) {
			minuteAt = now;
			gRecent.clear();
			gRecentNet.clear();
		}

		if (now - statsAt >= STATS_SEC) {
			statsAt = now;
			printf("tunnels %llu, unmatched %llu, refused %llu, bad %llu, no handle %llu, open %zu\n", (unsigned long long)gStats.joined, (unsigned long long)gStats.unmatched,
				(unsigned long long)gStats.refused, (unsigned long long)gStats.bad, (unsigned long long)gStats.full, gConns.size());
			fflush(stdout);
			gStats = Stats();
		}
	}

	for (auto &conn: gConns)
		Kill(conn.get());

	gConns.clear();
	sock_close(listener);
	SSL_CTX_free(ctx);
	printf("fdcx-dcrelay stopped\n");
	return 0;
}
