/*
 * vim:tw=80:ai:tabstop=4:softtabstop=4:shiftwidth=4:expandtab
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 *
 * (C) Copyright Kevin Timmerman 2007
 * (C) Copyright Kevin Timmerman 2008
 */

#include "usblan.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <string>
#include <fcntl.h>

#ifdef _WIN32
#include <winsock.h>
#else
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>
#define closesocket close
#define SOCKET int
#define SOCKET_ERROR -1
#define INVALID_SOCKET -1
#endif

#ifdef __FreeBSD__
#include <netinet/in.h>
#endif

#include "libconcord.h"
#include "lc_internal.h"

#ifdef HAVE_USBNET_LINK
#include "usbnet_link.h"
#endif

/*
 * Two ways to reach a usbnet remote. The direct USB link (usbnet_link.cpp)
 * needs no OS driver and is tried first; the socket path relies on an OS
 * network interface to the remote (Logitech's driver on Windows, or zaurus
 * and a DHCP server on Linux) and is used when the link cannot claim it.
 */
enum UsbLanTransport { TRANSPORT_NONE, TRANSPORT_SOCKET, TRANSPORT_LINK };
static UsbLanTransport transport = TRANSPORT_NONE;
static int link_conn = -1;

static SOCKET sock = INVALID_SOCKET;

const char * const remote_ip_address = "169.254.1.2";
const uint16_t remote_port = 3074;
const int connect_timeout = 1; // try to connect for 1 seconds

const char * const http_get_cmd = "\
GET /xmluserrfsetting HTTP/1.1\r\n\
User-Agent: Jakarta Commons-HttpClient/3.1\r\n\
Host: 169.254.1.2\r\n\
\r\n";

int InitializeUsbLan(void)
{
    return 0;
}

int ShutdownUsbLan(void)
{
    int err=0;

#ifdef HAVE_USBNET_LINK
    if (transport == TRANSPORT_LINK) {
        UsbNetLink_Disconnect(link_conn);
        link_conn = -1;
        UsbNetLink_Close();
    }
#endif
    transport = TRANSPORT_NONE;

    // Close the socket
    if (sock != INVALID_SOCKET) {
        err = closesocket(sock);
        sock = INVALID_SOCKET;
        if (err) {
            report_net_error("closesocket()");
            return LC_ERROR_OS_NET;
        }
    }

    return 0;
}

#ifdef HAVE_USBNET_LINK
/*
 * How long a remote that has just been plugged in or reset may take to ask for
 * its address. Awake, a Harmony 900 asks every 0.3 s; in Safe Mode it backs off
 * like any DHCP client - 4, 8, 16 then 32 s between DISCOVERs, round again,
 * the "secs" field counting on regardless (and a USB reset does not restart
 * it). Answered once, it keeps the address and answers at once thereafter.
 */
static const unsigned int link_open_timeout_ms = 40000;
static const unsigned int link_connect_timeout_ms = 10000;
static const unsigned int link_recv_timeout_ms = 30000;

static int FindUsbLanRemoteOverUsb(void)
{
    int err = UsbNetLink_Open(link_open_timeout_ms);
    if (err)
        return err;
    link_conn = UsbNetLink_Connect(remote_port, link_connect_timeout_ms);
    if (link_conn < 0) {
        err = -link_conn;
        link_conn = -1;
        UsbNetLink_Close();
        return err;
    }
    debug("Connected to the remote over USB!");
    return 0;
}
#endif

static int FindUsbLanRemoteOverSocket(void);

int FindUsbLanRemote(void)
{
    ShutdownUsbLan();
#ifdef HAVE_USBNET_LINK
    if (FindUsbLanRemoteOverUsb() == 0) {
        transport = TRANSPORT_LINK;
        return 0;
    }
#endif
    int err = FindUsbLanRemoteOverSocket();
    if (err == 0)
        transport = TRANSPORT_SOCKET;
    return err;
}

static int FindUsbLanRemoteOverSocket(void)
{
    int err;

    hostent* addr = gethostbyname(remote_ip_address);

    if (!addr) {
        report_net_error("gethostbyname()");
        return LC_ERROR_OS_NET;
    }

    sockaddr_in sa;
    memcpy(&(sa.sin_addr), addr->h_addr, addr->h_length);
    sa.sin_family = AF_INET;        // TCP/IP
    sa.sin_port = htons(remote_port);    // Port 3074

    sock = socket(sa.sin_family, SOCK_STREAM, 0);    // TCP
    //sock = socket(sa.sin_family, SOCK_DGRAM, 0);    // UDP

    // Make the socket non-blocking so it doesn't hang on systems that 
    // don't have a usbnet remote.
    fd_set wset;
    FD_ZERO(&wset);
    FD_SET(sock, &wset);
    struct timeval tv;
    tv.tv_sec = connect_timeout;
    tv.tv_usec = 0;
#ifdef _WIN32
    u_long non_blocking = 1;
    if(ioctlsocket(sock, FIONBIO, &non_blocking) != 0) {
        report_net_error("ioctlsocket()");
        return LC_ERROR_OS_NET;
    }
#else
    int flags = 0;
    if((flags = fcntl(sock, F_GETFL, 0)) < 0) {
        report_net_error("fcntl()");
        return LC_ERROR_OS_NET;
    }
    if(fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        report_net_error("fcntl()");
        return LC_ERROR_OS_NET;
    }
#endif

    if ((err = connect(sock,(struct sockaddr*)&sa,sizeof(sa)))) {
#ifdef _WIN32
        if (WSAGetLastError() != WSAEWOULDBLOCK) {
#else
        if (errno != EINPROGRESS) {
#endif
            report_net_error("connect()");
            return LC_ERROR_OS_NET;
        }
    }

    if ((err = select(sock+1, NULL, &wset, NULL, &tv)) <= 0) {
        report_net_error("select()");
        return LC_ERROR_OS_NET;
    }

    // Writable also means a connection that failed: ask which it was.
    int so_error = 0;
#ifdef _WIN32
    int so_len = sizeof(so_error);
#else
    socklen_t so_len = sizeof(so_error);
#endif
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_error, &so_len)
        || so_error) {
        debug("connect() failed: %s", strerror(so_error));
        return LC_ERROR_OS_NET;
    }

    // Change the socket back to blocking which should be fine now that we
    // connected.
#ifdef _WIN32
    non_blocking = 0;
    if(ioctlsocket(sock, FIONBIO, &non_blocking) != 0) {
        report_net_error("ioctlsocket()");
        return LC_ERROR_OS_NET;
    }
#else
    if((flags = fcntl(sock, F_GETFL, 0)) < 0) {
        report_net_error("fcntl()");
        return LC_ERROR_OS_NET;
    }
    if(fcntl(sock, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        report_net_error("fcntl()");
        return LC_ERROR_OS_NET;
    }
#endif

    debug("Connected to USB LAN driver!");

    return 0;
}

int UsbLan_Write(unsigned int len, uint8_t *data)
{
#ifdef HAVE_USBNET_LINK
    if (transport == TRANSPORT_LINK) {
        int err = UsbNetLink_Send(link_conn, data, len);
        if (err)
            return err;
        debug_packet("%i bytes sent", len);
        return 0;
    }
#endif
    int err = send(sock, reinterpret_cast<char*>(data), len, 0);

    if (err == SOCKET_ERROR) {
        report_net_error("send()");
        return LC_ERROR_OS_NET;
    }

    debug_packet("%i bytes sent", err);

    return 0;
}


int UsbLan_Read(unsigned int &len, uint8_t *data, unsigned int timeout_ms)
{
#ifdef HAVE_USBNET_LINK
    if (transport == TRANSPORT_LINK) {
        int err = UsbNetLink_Recv(link_conn, data, len,
            timeout_ms ? timeout_ms : link_recv_timeout_ms);
        if (err) {
            len = 0;
            return err;
        }
        debug_packet("%i bytes received", len);
        return 0;
    }
#endif
    if (timeout_ms) {
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(sock, &rset);
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        if (select(sock+1, &rset, NULL, NULL, &tv) <= 0) {
            debug("nothing received in %u ms", timeout_ms);
            len = 0;
            return LC_ERROR_OS_NET;
        }
    }
    int err = recv(sock, reinterpret_cast<char*>(data), len, 0);

    if (err == SOCKET_ERROR) {
        report_net_error("recv()");
        len = 0;
        return LC_ERROR_OS_NET;
    } 

    len = static_cast<unsigned int>(err);
    debug_packet("%i bytes received", len);

    return 0;
}

/* The body of an HTTP response, as a new string. */
static int HttpBody(char *response, char **data)
{
    char *body = strstr(response, "\r\n\r\n"); // end of the http header
    if (body == NULL) {
        report_net_error("strstr()");
        return LC_ERROR_OS_NET;
    }
    body += 4;
    *data = new char[strlen(body)+1];
    strncpy(*data, body, strlen(body)+1);
    return 0;
}

#ifdef HAVE_USBNET_LINK
static int GetXMLUserRFSettingOverUsb(char **data)
{
    char buf[4096];
    // The remote's web server can be slow to answer while the remote is
    // still busy after a reset; the socket path waits as long as connect()
    // does, so this waits as long as a read.
    int conn = UsbNetLink_Connect(80, link_recv_timeout_ms);
    if (conn < 0)
        return -conn;
    debug("Connected to the remote's web server over USB!");

    int err = UsbNetLink_Send(conn, reinterpret_cast<const uint8_t*>(
        http_get_cmd), strlen(http_get_cmd));
    unsigned int len = 0;
    while (!err && len < sizeof(buf) - 1) {
        unsigned int got = sizeof(buf) - 1 - len;
        err = UsbNetLink_Recv(conn, reinterpret_cast<uint8_t*>(buf + len),
                              got, link_recv_timeout_ms);
        if (err || got == 0)      // 0: the server closed the connection
            break;
        len += got;
    }
    UsbNetLink_Disconnect(conn);
    if (err)
        return err;
    buf[len] = '\0';
    return HttpBody(buf, data);
}
#endif

int GetXMLUserRFSetting(char **data)
{
    int err;
    int web_sock;
    char buf[4096];

#ifdef HAVE_USBNET_LINK
    if (transport == TRANSPORT_LINK)
        return GetXMLUserRFSettingOverUsb(data);
#endif

    hostent* addr = gethostbyname(remote_ip_address);

    if (!addr) {
        report_net_error("gethostbyname()");
        return LC_ERROR_OS_NET;
    }

    sockaddr_in sa;
    memcpy(&(sa.sin_addr), addr->h_addr, addr->h_length);
    sa.sin_family = AF_INET;        // TCP/IP
    sa.sin_port = htons(80);                // Web Server port

    web_sock = socket(sa.sin_family, SOCK_STREAM, 0);    // TCP

    if ((err = connect(web_sock,(struct sockaddr*)&sa,sizeof(sa)))) {
        report_net_error("connect()");
        closesocket(web_sock);
        return LC_ERROR_OS_NET;
    }
    debug("Connected to USB LAN web server!");

    err = send(web_sock, http_get_cmd, strlen(http_get_cmd), 0);
    if (err == SOCKET_ERROR) {
        report_net_error("send()");
        closesocket(web_sock);
        return LC_ERROR_OS_NET;
    }
    debug_packet("%i bytes sent", err);

    unsigned int len = 0;
    char* buf_ptr = buf;
    do {
        // One byte is kept for the terminator.
        err = recv(web_sock, buf_ptr, sizeof(buf)-1-len, 0);
        if (err == SOCKET_ERROR) {
            report_net_error("recv()");
            closesocket(web_sock);
            return LC_ERROR_OS_NET;
        }
        len += err;
        buf_ptr += err;
        debug_packet("%i bytes received", err);
    } while (err > 0 && len < sizeof(buf)-1); // recv returns 0 at the end
    closesocket(web_sock);
    buf[len] = '\0';

    return HttpBody(buf, data);
}


/*
 * FTP, for a file the region protocol will not hand back (UsbLan_GetFile in
 * usblan.h). Passive mode, binary, one file: the remote's ftpd (QNX) answers a
 * PASV with its own address, which is the only peer there is, so only the port
 * is taken from the reply.
 */
namespace {

const uint16_t ftp_port = 21;
const unsigned int ftp_timeout_ms = 30000;

struct FtpStream {
    int conn;          // a usbnet link connection, or -1
    SOCKET sock;       // a socket, or INVALID_SOCKET
};

int StreamOpen(uint16_t port, FtpStream &s)
{
    s.conn = -1;
    s.sock = INVALID_SOCKET;
#ifdef HAVE_USBNET_LINK
    if (transport == TRANSPORT_LINK) {
        int conn = UsbNetLink_Connect(port, link_connect_timeout_ms);
        if (conn < 0)
            return -conn;
        s.conn = conn;
        return 0;
    }
#endif
    hostent *addr = gethostbyname(remote_ip_address);
    if (!addr) {
        report_net_error("gethostbyname()");
        return LC_ERROR_OS_NET;
    }
    sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    memcpy(&(sa.sin_addr), addr->h_addr, addr->h_length);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    s.sock = socket(sa.sin_family, SOCK_STREAM, 0);
    if (s.sock == INVALID_SOCKET) {
        report_net_error("socket()");
        return LC_ERROR_OS_NET;
    }
#ifdef _WIN32
    DWORD timeout = ftp_timeout_ms;
#else
    struct timeval timeout;
    timeout.tv_sec = ftp_timeout_ms / 1000;
    timeout.tv_usec = 0;
#endif
    setsockopt(s.sock, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    if (connect(s.sock, (struct sockaddr*)&sa, sizeof(sa))) {
        report_net_error("connect()");
        closesocket(s.sock);
        s.sock = INVALID_SOCKET;
        return LC_ERROR_CONNECT;
    }
    return 0;
}

int StreamSend(FtpStream &s, const std::string &text)
{
#ifdef HAVE_USBNET_LINK
    if (s.conn >= 0)
        return UsbNetLink_Send(s.conn,
            reinterpret_cast<const uint8_t*>(text.data()), text.size());
#endif
    size_t sent = 0;
    while (sent < text.size()) {
        int n = send(s.sock, text.data() + sent, text.size() - sent, 0);
        if (n == SOCKET_ERROR) {
            report_net_error("send()");
            return LC_ERROR_OS_NET;
        }
        sent += n;
    }
    return 0;
}

/* `len` in: room in `buf`; out: bytes read, 0 when the remote closed. */
int StreamRecv(FtpStream &s, uint8_t *buf, unsigned int &len)
{
#ifdef HAVE_USBNET_LINK
    if (s.conn >= 0)
        return UsbNetLink_Recv(s.conn, buf, len, ftp_timeout_ms);
#endif
    int n = recv(s.sock, reinterpret_cast<char*>(buf), len, 0);
    if (n == SOCKET_ERROR) {
        report_net_error("recv()");
        len = 0;
        return LC_ERROR_OS_NET;
    }
    len = n;
    return 0;
}

void StreamClose(FtpStream &s)
{
#ifdef HAVE_USBNET_LINK
    if (s.conn >= 0)
        UsbNetLink_Disconnect(s.conn);
#endif
    if (s.sock != INVALID_SOCKET)
        closesocket(s.sock);
    s.conn = -1;
    s.sock = INVALID_SOCKET;
}

/*
 * One reply: "NNN text", or several lines "NNN-..." ending with "NNN text".
 * `pending` keeps what arrived after it for the next reply.
 */
int FtpReply(FtpStream &s, std::string &pending, int &code, std::string &text)
{
    code = 0;
    text.clear();
    for (;;) {
        size_t eol;
        while ((eol = pending.find("\r\n")) != std::string::npos) {
            std::string line = pending.substr(0, eol);
            pending.erase(0, eol + 2);
            text += line + "\n";
            if (line.size() >= 4 && isdigit((unsigned char)line[0])
                && isdigit((unsigned char)line[1])
                && isdigit((unsigned char)line[2]) && line[3] == ' ') {
                const int this_code = atoi(line.substr(0, 3).c_str());
                if (code == 0 || this_code == code) {
                    code = this_code;
                    debug("ftp: %s", line.c_str());
                    return 0;
                }
            } else if (code == 0 && line.size() >= 4 && line[3] == '-') {
                code = atoi(line.substr(0, 3).c_str());
            }
        }
        uint8_t buf[1024];
        unsigned int len = sizeof(buf);
        int err = StreamRecv(s, buf, len);
        if (err)
            return err;
        if (len == 0)
            return LC_ERROR_READ;           // closed in the middle of a reply
        pending.append(reinterpret_cast<char*>(buf), len);
    }
}

int FtpCommand(FtpStream &s, std::string &pending, const std::string &command,
               int &code, std::string &text)
{
    debug("ftp> %s", command.compare(0, 5, "PASS ") == 0 ? "PASS ..."
                                                          : command.c_str());
    int err = StreamSend(s, command + "\r\n");
    if (err)
        return err;
    return FtpReply(s, pending, code, text);
}

/* The port of a "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)" reply. */
int PassivePort(const std::string &text)
{
    size_t open = text.find('(');
    unsigned int n[6];
    if (open == std::string::npos
        || sscanf(text.c_str() + open + 1, "%u,%u,%u,%u,%u,%u", &n[0], &n[1],
                  &n[2], &n[3], &n[4], &n[5]) != 6
        || n[4] > 255 || n[5] > 255) {
        return -1;
    }
    return (n[4] << 8) | n[5];
}

}  // namespace

int UsbLan_GetFile(const char *user, const char *password, const char *path,
                   std::vector<uint8_t> &out, lc_callback cb, void *cb_arg,
                   uint32_t cb_stage)
{
    if (transport == TRANSPORT_NONE)
        return LC_ERROR_CONNECT;
    out.clear();

    FtpStream control;
    int err = StreamOpen(ftp_port, control);
    if (err) {
        debug("the remote's FTP server does not answer");
        return LC_ERROR_CONNECT;
    }
    std::string pending, text;
    int code = 0;
    uint32_t total = 0;
    FtpStream data;
    data.conn = -1;
    data.sock = INVALID_SOCKET;
    uint32_t cb_count = 0;

    do {
        if ((err = FtpReply(control, pending, code, text)))
            break;
        if (code != 220) {
            err = LC_ERROR_CONNECT;
            break;
        }
        if ((err = FtpCommand(control, pending, std::string("USER ") + user,
                              code, text)))
            break;
        if (code == 331) {
            if ((err = FtpCommand(control, pending,
                                  std::string("PASS ") + password, code, text)))
                break;
        }
        if (code != 230) {
            debug("the remote refused the FTP login");
            err = LC_ERROR_UNSUPP;
            break;
        }
        if ((err = FtpCommand(control, pending, "TYPE I", code, text)))
            break;
        if (code != 200) {
            err = LC_ERROR_READ;
            break;
        }
        // The size, for progress; a server without SIZE still sends the file.
        if ((err = FtpCommand(control, pending, std::string("SIZE ") + path,
                              code, text)))
            break;
        if (code == 213)
            total = strtoul(text.c_str() + 4, NULL, 10);
        if ((err = FtpCommand(control, pending, "PASV", code, text)))
            break;
        const int port = code == 227 ? PassivePort(text) : -1;
        if (port <= 0) {
            debug("no passive port in the reply");
            err = LC_ERROR_READ;
            break;
        }
        if ((err = StreamOpen(port, data)))
            break;
        if ((err = FtpCommand(control, pending, std::string("RETR ") + path,
                              code, text)))
            break;
        if (code != 150 && code != 125) {
            debug("the remote will not send %s", path);
            err = LC_ERROR_READ;
            break;
        }
        if (cb)
            cb(cb_stage, cb_count++, 0, total, LC_CB_COUNTER_TYPE_BYTES,
               cb_arg, NULL);
        std::vector<uint8_t> buf(65536);
        for (;;) {
            unsigned int len = buf.size();
            if ((err = StreamRecv(data, &buf[0], len)))
                break;
            if (len == 0)
                break;                      // the server closed: all sent
            out.insert(out.end(), buf.begin(), buf.begin() + len);
            if (cb)
                cb(cb_stage, cb_count++, out.size(),
                   total > out.size() ? total : out.size(),
                   LC_CB_COUNTER_TYPE_BYTES, cb_arg, NULL);
        }
        StreamClose(data);
        if (err)
            break;
        if ((err = FtpReply(control, pending, code, text)))
            break;
        if (code != 226 && code != 250) {
            err = LC_ERROR_READ;
            break;
        }
        if (total && out.size() != total) {
            debug("got %u bytes of %u", (unsigned int)out.size(), total);
            err = LC_ERROR_READ;
            break;
        }
        debug("fetched %s: %u bytes", path, (unsigned int)out.size());
        FtpCommand(control, pending, "QUIT", code, text);
    } while (false);

    StreamClose(data);
    StreamClose(control);
    if (err)
        out.clear();
    return err;
}
