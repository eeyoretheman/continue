# Continue

A simple eBPF-powered rate-limiter

## Usage

```
Usage: ./continue <interface> <rule1> [rule2] [rule3] ...

Rule formats:
  <ip_address>:<rate>              - Rate limit all traffic from IP
  <ip_address>:<port>:<rate>       - Rate limit traffic from IP:port

Rate can be integer or decimal (e.g., 1000, 100.5, 0.5)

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