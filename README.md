## What?

Connect to a remote RPCAP server and stream packets into a FIFO or a file.

For whatever reason libpcap did not compile rpcap support for Linux by default.

Licensed under BSD-3-Clause

<details><summary>crappy notes</summary><p>

New connection:
 daemon_serviceloop()
 rpcapd_recv_msg_header
   struct rpcap_header
   auth phase ver=0
   header.type = RPCAP_MSG_*
   RPCAP_MSG_CLOSE
   RPCAP_MSG_ERROR
   
   RPCAP_MSG_AUTH_REQ
   RPCAP_MSG_FINDALLIF_REQ
   RPCAP_MSG_OPEN_REQ
   RPCAP_MSG_STARTCAP_REQ
   - after start, server give us a port we need to connect to
     then we connect to: daemon_thrdatamain
       RPCAP_MSG_PACKET
       rpcap_pkthdr
       then raw packet
 rpcap_senderror

mkfifo output.pcap
wireshark -k -i output.pcap

</p></details>
