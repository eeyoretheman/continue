# Continue

A simple eBPF-powered rate limiter

## Usage

```
Usage: ./continue <interface> <rule1> [rule2] [rule3] ...

Rule formats:
  <ip_address>:<rate>               - Rate limit all traffic FROM IP
  <ip_address>:<port>:<rate>        - Rate limit traffic FROM IP:PORT

  Experimental:
  dst:<ip_address>:<rate>           - Rate limit all traffic TO IP
  dst:<ip_address>:<port>:<rate>    - Rate limit all traffic TO IP:PORT

Rate can be integer or decimal (ex. 1000, 100.5, 0.5)

Examples:
  ./continue eth0 192.168.1.100:1000
    Rate limit 192.168.1.100 to 1000 packets/sec

  ./continue eth0 192.168.1.100:8080:500.5
    Rate limit 192.168.1.100:8080 to 500.5 packets/sec

  ./continue eth0 192.168.1.100:0.5
    Rate limit 192.168.1.100 to 0.5 packets/sec (1 packet every 2 seconds)

  ./continue eth0 192.168.1.100:1000 10.0.0.5:80:200.25
    Multiple rules
```

Logs written to STDERR:
```
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:58800 | Rate: 5.05 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:58800 | Rate: 5.05 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:58800 | Rate: 3.24 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:58800 | Rate: 1.19 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:58800 | Rate: 1.17 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:58800 | Rate: 0.76 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:58800 | Rate: 0.68 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 6.79 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 6.59 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 3.53 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 1.52 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 1.47 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 0.96 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 0.88 pps | Total: 2 packets
[DROPPED] 45.77.126.18:80 -> 192.168.1.153:56346 | Rate: 0.57 pps | Total: 2 packets
```