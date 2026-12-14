<?php
declare(strict_types=1);

require __DIR__ . '/../src/Net.php';

use Auditlane\Net;

$fail = 0;
$n = 0;
function eq($got, $want, string $name): void
{
    global $fail, $n;
    $n++;
    if ($got !== $want) {
        $fail++;
        echo "FAIL $name\n  got:  " . json_encode($got) . "\n  want: " . json_encode($want) . "\n";
    }
}
function throws(callable $f, string $name): void
{
    global $fail, $n;
    $n++;
    try {
        $f();
        $fail++;
        echo "FAIL $name (no exception)\n";
    } catch (Throwable $e) {
    }
}

$s = Net::subnet('192.168.1.77/24');
eq($s['network'], '192.168.1.0', 'network');
eq($s['broadcast'], '192.168.1.255', 'broadcast');
eq($s['usable_hosts'], 254, 'usable /24');
eq($s['wildcard'], '0.0.0.255', 'wildcard');
eq($s['type'], 'Private (RFC 1918)', 'private');
eq(Net::subnet('10.0.0.0/8')['total_addresses'], 16777216, '/8 total');
eq(Net::subnet('10.0.0.0/30')['usable_hosts'], 2, '/30 usable');
eq(Net::subnet('10.0.0.0/31')['usable_hosts'], 2, '/31 point-to-point');
eq(Net::subnet('10.0.0.5/32')['usable_hosts'], 1, '/32 host');
eq(Net::subnet('0.0.0.0/0')['total_addresses'], 4294967296, '/0 total');
eq(Net::subnet('100.64.1.0/24')['type'], 'Shared address space / CGNAT (RFC 6598)', 'cgnat');
eq(Net::subnet('8.8.8.0/24')['type'], 'Public', 'public');
eq(Net::subnet('172.31.0.0/16')['type'], 'Private (RFC 1918)', '172.31 private');
eq(Net::subnet('172.32.0.0/16')['type'], 'Public', '172.32 public');
eq(Net::subnet('224.0.0.1/32')['type'], 'Multicast', 'multicast');

eq(Net::wildcard('255.255.255.0')['wildcard'], '0.0.0.255', 'mask to wildcard');
eq(Net::wildcard('0.0.0.255')['prefix'], 24, 'wildcard to prefix');
eq(Net::wildcard('/20')['netmask'], '255.255.240.0', 'prefix to mask');
throws(fn() => Net::wildcard('255.0.255.0'), 'non-contiguous mask');

eq(Net::smallestContaining('10.0.0.1', '10.0.0.50'), '10.0.0.0/26', 'smallest containing');
eq(Net::rangeToCidrs('10.0.0.0', '10.0.0.255'), ['10.0.0.0/24'], 'range exact /24');
eq(Net::rangeToCidrs('10.0.0.1', '10.0.0.1'), ['10.0.0.1/32'], 'single address');
eq(Net::rangeToCidrs('0.0.0.0', '255.255.255.255'), ['0.0.0.0/0'], 'whole space');
eq(count(Net::rangeToCidrs('10.0.0.1', '10.0.0.50')), 8, 'range block count');
throws(fn() => Net::rangeToCidrs('10.0.0.9', '10.0.0.1'), 'reversed range');

$v = Net::vlsm('192.168.0.0/24', [10, 100, 20, 50]);
eq(array_column($v, 'cidr'), ['192.168.0.0/25', '192.168.0.128/26', '192.168.0.192/27', '192.168.0.224/28'], 'vlsm order');
eq($v[0]['unused_hosts'], 26, 'vlsm unused');
throws(fn() => Net::vlsm('192.168.0.0/24', [200, 200]), 'vlsm overflow');
throws(fn() => Net::vlsm('192.168.0.0/24', [0]), 'vlsm zero hosts');

$r = Net::ipv6Split('2001:db8::/32', 48, 3);
eq($r['total'], '65536', 'ipv6 total /32->/48');
eq($r['subnets'], ['2001:db8::/48', '2001:db8:1::/48', '2001:db8:2::/48'], 'ipv6 first three');
eq(Net::ipv6Split('2001:db8::/32', 64)['total'], '4294967296', 'ipv6 /32->/64');
eq(Net::ipv6Split('2001:db8::/48', 48, 5)['subnets'], ['2001:db8::/48'], 'ipv6 same prefix');
eq(Net::ipv6Split('2001:db8::/32', 128)['total'], '79228162514264337593543950336', 'ipv6 2^96 exact');
eq(Net::ipv6Split('2001:db8:abcd::1/48', 56, 2)['subnets'], ['2001:db8:abcd::/56', '2001:db8:abcd:100::/56'], 'ipv6 host bits cleared');
throws(fn() => Net::ipv6Split('2001:db8::/48', 40), 'ipv6 shorter new prefix');
throws(fn() => Net::ip2int('300.1.1.1'), 'bad ip');

echo "$n checks, $fail failed\n";
exit($fail ? 1 : 0);
