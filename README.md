# Auditlane netcalc

Small, dependency-free network calculators for IT teams, in plain PHP 8.1+.
Subnets, wildcard masks, address ranges, VLSM planning and IPv6 prefix splitting,
as a library and a command line tool.

Published by ITCM (IT Consulting Management). Browser versions of these calculators:
<https://itconsultingmanagement.com/tools>

## Install

```
composer require auditlane/netcalc
```

or just copy `src/Net.php` into your project. There are no dependencies.

## Command line

```
bin/auditlane subnet 192.168.1.0/24
bin/auditlane wildcard 255.255.255.0
bin/auditlane range 10.0.0.1 10.0.0.50
bin/auditlane vlsm 192.168.0.0/24 100 50 20 10
bin/auditlane ipv6 2001:db8::/32 48 4
```

Example:

```
$ bin/auditlane vlsm 192.168.0.0/24 100 50 20 10
192.168.0.0/25     need 100    usable 126    192.168.0.1 - 192.168.0.126
192.168.0.128/26   need 50     usable 62     192.168.0.129 - 192.168.0.190
192.168.0.192/27   need 20     usable 30     192.168.0.193 - 192.168.0.222
192.168.0.224/28   need 10     usable 14     192.168.0.225 - 192.168.0.238
```

## Library

```php
require 'src/Net.php';
use Auditlane\Net;

Net::subnet('192.168.1.77/24');            // network, broadcast, first/last host, mask, wildcard, counts, address type
Net::wildcard('255.255.255.192');          // mask <-> wildcard <-> prefix (also accepts /26 or 0.0.0.63)
Net::rangeToCidrs('10.0.0.1', '10.0.0.50'); // minimal exact CIDR cover
Net::smallestContaining('10.0.0.1', '10.0.0.50'); // 10.0.0.0/26
Net::vlsm('192.168.0.0/24', [100, 50, 20, 10]);   // largest first, aligned allocations
Net::ipv6Split('2001:db8::/32', 48, 4);    // first 4 /48 subnets and the exact total count
```

## Behaviour worth knowing

- `/31` is treated as a point-to-point link with 2 usable addresses (RFC 3021) and `/32` as a single host.
- VLSM allocates the largest requests first and aligns every block to its own size.
  A request for N hosts needs N + 2 addresses (network and broadcast), rounded up to a power of two, minimum a /30.
- IPv6 totals are exact decimal strings (for example 2^96), not floating point.
- Address types: private (RFC 1918), CGNAT (RFC 6598), loopback, link-local, documentation (RFC 5737), multicast, reserved, public.

## Tests

```
php tests/run.php
```

## License

MIT. See `LICENSE`.
