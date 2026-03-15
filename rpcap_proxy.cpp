// SPDX-License-Identifier: BSD-3-Clause

#include <arpa/inet.h>
#include <netinet/ip6.h>
#include <pcap/pcap.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "rpcap-protocol.h"

#define DIE_IF(cond, fmt, ...)                                                           \
  do {                                                                                   \
    if (cond) {                                                                          \
      fprintf(stderr, fmt "\n", ##__VA_ARGS__);                                          \
      exit(1);                                                                           \
    }                                                                                    \
  } while (0)

static_assert(sizeof(struct rpcap_header) == 8);
static_assert(sizeof(struct rpcap_auth) == 8);
static_assert(sizeof(struct rpcap_authreply) == 8);

void WriteExact(int fd, const void *data_in, size_t len) {
  const char *data = static_cast<const char *>(data_in);
  size_t sent = 0;
  while (sent < len) {
    int ret = write(fd, data + sent, len - sent);
    DIE_IF(ret < 0, "write() fail: %s", std::strerror(errno));
    DIE_IF(ret == 0, "write() returns 0");
    sent += ret;
  }
}

void ReadExact(int fd, void *data_out, size_t len) {
  char *data = static_cast<char *>(data_out);
  size_t received = 0;
  while (received < len) {
    int ret = read(fd, data + received, len - received);
    DIE_IF(ret < 0, "read() fail: %s", std::strerror(errno));
    DIE_IF(ret == 0, "read() returns 0");
    received += ret;
  }
}

void SendMessage(int fd, uint8_t ver, uint8_t type, uint16_t value, const void *payload,
                 uint32_t payload_len) {
  struct rpcap_header hdr{
      .ver = ver,
      .type = type,
      .value = htons(value),
      .plen = htonl(payload_len),
  };
  WriteExact(fd, &hdr, sizeof(hdr));
  if (payload_len > 0)
    WriteExact(fd, payload, payload_len);
}

template <typename PayloadT>
void SendMessage(int fd, uint8_t ver, uint8_t type, uint16_t value,
                 const PayloadT &payload) {
  SendMessage(fd, ver, type, value, &payload, sizeof(PayloadT));
}

void SendMessage(int fd, uint8_t ver, uint8_t type, uint16_t value) {
  SendMessage(fd, ver, type, value, nullptr, 0);
}

std::string RecvMessage(int fd, rpcap_header *hdr) {
  ReadExact(fd, hdr, sizeof(*hdr));
  int payload_len = ntohl(hdr->plen);
  std::string ret(payload_len, '\0');
  ReadExact(fd, ret.data(), payload_len);
  if (hdr->type == RPCAP_MSG_ERROR)
    std::printf("Received error message: %s\n", ret.c_str());
  return ret;
}

void ExchangeNullAuth(int fd) {
  SendMessage(fd, 0, RPCAP_MSG_AUTH_REQ, 0,
              rpcap_auth{
                  .type = RPCAP_RMTAUTH_NULL,
                  .dummy = 0,
                  .slen1 = 0,
                  .slen2 = 0,
              });
  rpcap_header hdr;
  auto payload = RecvMessage(fd, &hdr);
  std::printf("ver=%d type=%#x val=%d data=", hdr.ver, hdr.type, ntohs(hdr.value));
  for (char ch : payload)
    std::printf("%02x ", static_cast<uint8_t>(ch));
  std::printf("\n");

  DIE_IF(hdr.type != RPCAP_MSG_AUTH_REPLY, "Unexpected reply");
  DIE_IF(payload.size() != sizeof(struct rpcap_authreply), "Unexpected length");
  const auto *reply = reinterpret_cast<rpcap_authreply *>(payload.data());
  std::printf("minver=%d maxver=%d magic=%#x\n", reply->minvers, reply->maxvers,
              reply->byte_order_magic);
  DIE_IF(reply->byte_order_magic != RPCAP_BYTE_ORDER_MAGIC, "Who's using big endian?");
  DIE_IF(reply->minvers != 0 || reply->maxvers != 0, "Unexpected vers");
}

std::string ExtractString(const std::string &buf, int &offset, int len) {
  DIE_IF(static_cast<size_t>(offset + len) > buf.size(), "out of bound");
  std::string ret(buf.data() + offset, len);
  offset += len;
  return ret;
}

template <typename StructT>
void ExtractStruct(const std::string &buf, int &offset, StructT *out) {
  DIE_IF(offset + sizeof(StructT) > buf.size(), "out of bound");
  std::memcpy(out, buf.data() + offset, sizeof(StructT));
  offset += sizeof(StructT);
}

void PrintAddr(const rpcap_findalldevs_ifaddr &addr) {
  auto pr = [](const rpcap_sockaddr *ad) {
    char tmp[128];
    if (ntohs(ad->family) == AF_INET) {
      DIE_IF(nullptr == inet_ntop(AF_INET,
                                  &reinterpret_cast<const rpcap_sockaddr_in *>(ad)->addr,
                                  tmp, 128),
             "inet_ntop() fail");
    } else if (ntohs(ad->family) == AF_INET6 || ntohs(ad->family) == RPCAP_AF_INET6) {
      DIE_IF(nullptr == inet_ntop(AF_INET6,
                                  &reinterpret_cast<const rpcap_sockaddr_in6 *>(ad)->addr,
                                  tmp, 128),
             "inet_ntop() fail");
    } else if (ntohs(ad->family) == 0) {
      std::printf("(null)");
      return;
    } else {
      DIE_IF(true, "unexpected AF %d", ntohs(ad->family));
    }
    std::printf("%s", tmp);
  };
  std::printf("    addr=");
  pr(&addr.addr);
  std::printf(" netmask=");
  pr(&addr.netmask);
  std::printf(" broadaddr=");
  pr(&addr.broadaddr);
  std::printf(" dstaddr=");
  pr(&addr.dstaddr);
  std::printf("\n");
}

// RPCAP_MSG_FINDALLIF_REPLY:
// - rpcap_header (hdr.value == interface num)
// - rpcap_findalldevs_if ifs[hdr.value]
// -   char lname[if.namelen]
// -   char ldescr[if.desclen]
// -   rpcap_findalldevs_ifaddr addrs[if.naddr]
// -     rpcap_sockaddr addr
// -     rpcap_sockaddr netmask
// -     rpcap_sockaddr broadcast_addr
// -     rpcap_sockaddr peer_addr
void GetInterfaceList(int fd) {
  SendMessage(fd, 0, RPCAP_MSG_FINDALLIF_REQ, 0);
  rpcap_header hdr;
  auto payload = RecvMessage(fd, &hdr);
  std::printf("ver=%d type=%#x val=%d\n", hdr.ver, hdr.type, ntohs(hdr.value));
  DIE_IF(hdr.type != RPCAP_MSG_FINDALLIF_REPLY, "unexpected replay");

  int offset = 0;
  for (int i = 0; i < ntohs(hdr.value); i++) {
    rpcap_findalldevs_if intf;
    ExtractStruct(payload, offset, &intf);
    std::string name = ExtractString(payload, offset, ntohs(intf.namelen));
    std::string desc = ExtractString(payload, offset, ntohs(intf.desclen));
    std::printf("Interface: %s\n", name.c_str());
    std::printf("    Desc: %s\n", desc.c_str());
    std::printf("    Flags: %#x\n", ntohl(intf.flags));
    for (int ai = 0; ai < ntohs(intf.naddr); ai++) {
      rpcap_findalldevs_ifaddr addr;
      ExtractStruct(payload, offset, &addr);
      PrintAddr(addr);
    }
  }
}

// Req payload = string, interface name
// Rsp payload = rpcap_openreply
void SelectInterface(int fd, const std::string &if_name, int32_t *linktype) {
  SendMessage(fd, 0, RPCAP_MSG_OPEN_REQ, 0, if_name.data(), if_name.size());

  rpcap_header hdr;
  auto payload = RecvMessage(fd, &hdr);
  std::printf("OPEN_RSP ver=%d type=%#x val=%d data=", hdr.ver, hdr.type,
              ntohs(hdr.value));
  for (char ch : payload)
    std::printf("%02x ", static_cast<uint8_t>(ch));
  std::printf("\n");

  DIE_IF(hdr.type != RPCAP_MSG_OPEN_REPLY, "Unexpected reply");
  DIE_IF(payload.size() != sizeof(struct rpcap_openreply), "Unexpected length");
  const auto *reply = reinterpret_cast<rpcap_openreply *>(payload.data());
  std::printf("linktype=%d tzoff=%d\n", ntohl(reply->linktype), ntohl(reply->tzoff));
  *linktype = ntohl(reply->linktype);
}

// Req: rpcap_startcapreq + rpcap_filter + rpcap_filterbpf_insn*
uint16_t StartCapture(int fd) {
  struct {
    struct rpcap_startcapreq req;
    struct rpcap_filter filter;
    struct rpcap_filterbpf_insn insn;
  } req = {
      .req =
          {
              .snaplen = htonl(1500),
              .read_timeout = htonl(500),
              .flags = htonl(RPCAP_STARTCAPREQ_FLAG_PROMISC),
              .portdata = 0,
          },
      .filter =
          {
              .filtertype = htons(RPCAP_UPDATEFILTER_BPF),
              .dummy = 0,
              .nitems = htonl(1),
          },
      .insn =
          {
              // A simple BPF program to capture all packets.
              .code = htons(BPF_RET),
              .jt = 0,
              .jf = 0,
              .k = htonl(0x40000),
          },
  };
  static_assert(sizeof(req) == 12 + 8 + 8);

  SendMessage(fd, 0, RPCAP_MSG_STARTCAP_REQ, 0, req);

  rpcap_header hdr;
  auto payload = RecvMessage(fd, &hdr);
  std::printf("START_RSP ver=%d type=%#x val=%d data=", hdr.ver, hdr.type,
              ntohs(hdr.value));
  for (char ch : payload)
    std::printf("%02x ", static_cast<uint8_t>(ch));
  std::printf("\n");

  DIE_IF(hdr.type != RPCAP_MSG_STARTCAP_REPLY, "Unexpected reply");
  DIE_IF(payload.size() != sizeof(struct rpcap_startcapreply), "Unexpected length");
  const auto *reply = reinterpret_cast<rpcap_startcapreply *>(payload.data());
  std::printf("bufsize=%d portdata=%d\n", ntohl(reply->bufsize), ntohs(reply->portdata));
  return ntohs(reply->portdata);
}

// #define SERVER_IP "::1"
#define SERVER_IP "::ffff:192.168.8.16"

void OpenDataConn(uint16_t dataport, uint32_t linktype) {
  int err;

  int datafd = socket(AF_INET6, SOCK_STREAM, 0);
  DIE_IF(datafd < 0, "socket() fail: %s", std::strerror(errno));

  struct sockaddr_in6 addr6;
  auto *addr = reinterpret_cast<struct sockaddr *>(&addr6);
  addr6.sin6_family = AF_INET6;
  addr6.sin6_port = htons(dataport);
  err = inet_pton(AF_INET6, SERVER_IP, &addr6.sin6_addr);
  DIE_IF(err <= 0, "inet_pton() fail: %s", std::strerror(errno));

  err = connect(datafd, addr, sizeof(addr6));
  DIE_IF(err != 0, "connect() fail: %s", std::strerror(errno));

  //
  int file_fd = open("output.pcap", O_WRONLY | O_CREAT, 0644);
  DIE_IF(file_fd < 0, "failed to open file %s", std::strerror(errno));

  pcap_file_header fheader {
    .magic = 0xA1B2C3D4,
    .version_major = 2,
    .version_minor = 4,
    .snaplen = 1500,
    .linktype = linktype,
  };
  WriteExact(file_fd, &fheader, sizeof(fheader));


  while (true) {
    rpcap_header hdr;
    auto payload = RecvMessage(datafd, &hdr);
    DIE_IF(hdr.type != RPCAP_MSG_PACKET, "unexpected packet type");
    auto *pkthdr = reinterpret_cast<rpcap_pkthdr *>(payload.data());
    pkthdr->timestamp_sec = ntohl(pkthdr->timestamp_sec);
    pkthdr->timestamp_usec = ntohl(pkthdr->timestamp_usec);
    pkthdr->caplen = ntohl(pkthdr->caplen);
    pkthdr->len = ntohl(pkthdr->len);
    WriteExact(file_fd, pkthdr, 4*4);
    WriteExact(file_fd, pkthdr+1, pkthdr->caplen);
  }

  close(file_fd);
}

void OpenConnection() {
  int err;

  int fd = socket(AF_INET6, SOCK_STREAM, 0);
  DIE_IF(fd < 0, "socket() fail: %s", std::strerror(errno));

  struct sockaddr_in6 addr6;
  auto *addr = reinterpret_cast<struct sockaddr *>(&addr6);
  addr6.sin6_family = AF_INET6;
  addr6.sin6_port = htons(2002);
  err = inet_pton(AF_INET6, SERVER_IP, &addr6.sin6_addr);
  DIE_IF(err <= 0, "inet_pton() fail: %s", std::strerror(errno));

  err = connect(fd, addr, sizeof(addr6));
  DIE_IF(err != 0, "connect() fail: %s", std::strerror(errno));

  std::printf("Connected.\n");
  ExchangeNullAuth(fd);
  std::printf("Authenticated\n");
  GetInterfaceList(fd);

  int32_t linktype;
  SelectInterface(fd, "radiotap2", &linktype);
  std::printf("Interface set.\n");
  uint16_t dataport = StartCapture(fd);
  std::printf("Data port on %d\n", dataport);
  OpenDataConn(dataport, linktype);

  std::this_thread::sleep_for(std::chrono::seconds(1));

  std::printf("Closing\n");
  err = shutdown(fd, SHUT_WR);
  DIE_IF(err != 0, "shutdown(WR) fail: %s", std::strerror(errno));
  do {
    uint8_t dummy[256];
    ssize_t ret = read(fd, dummy, 256);
    DIE_IF(ret < 0, "read() while shutdown: %s", std::strerror(errno));
    if (ret == 0)
      break;
  } while (true);
  close(fd);
  std::printf("Gracefully closed\n");
}

int main() { OpenConnection(); }
