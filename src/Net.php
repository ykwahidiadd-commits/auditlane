<?php
declare(strict_types=1);

namespace Auditlane;

/**
 * Network calculators with no dependencies: IPv4 subnets, wildcard masks,
 * address ranges, VLSM planning and IPv6 subnet splitting.
 */
final class Net
{
    // ---------- IPv4 helpers ----------

    public static function ip2int(string $ip): int
    {
        if (!preg_match('/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/', trim($ip), $m)) {
            throw new \InvalidArgumentException("Invalid IPv4 address: $ip");
        }
        $v = 0;
        for ($i = 1; $i <= 4; $i++) {
            if ((int)$m[$i] > 255) {
                throw new \InvalidArgumentException("Invalid IPv4 address: $ip");
            }
            $v = ($v << 8) | (int)$m[$i];
        }
        return $v;
    }

    public static function int2ip(int $v): string
    {
        return (($v >> 24) & 255) . '.' . (($v >> 16) & 255) . '.' . (($v >> 8) & 255) . '.' . ($v & 255);
    }

    public static function maskFromPrefix(int $p): int
    {
        if ($p < 0 || $p > 32) {
            throw new \InvalidArgumentException("Prefix must be 0-32: $p");
        }
        return $p === 0 ? 0 : ((0xFFFFFFFF << (32 - $p)) & 0xFFFFFFFF);
    }

    /** Prefix length for a contiguous subnet mask like 255.255.255.0, or null. */
    public static function prefixFromMask(string $mask): ?int
    {
        $m = self::ip2int($mask);
        $inv = (~$m) & 0xFFFFFFFF;
        if (($inv & ($inv + 1)) !== 0) {
            return null; // not contiguous
        }
        $p = 0;
        for ($i = 31; $i >= 0; $i--) {
            if ($m & (1 << $i)) {
                $p++;
            } else {
                break;
            }
        }
        return $p;
    }

    /** @return array{0:int,1:int} [address, prefix] from "a.b.c.d/n" (a bare address means /32) */
    public static function parseCidr(string $cidr): array
    {
        $cidr = trim($cidr);
        if (strpos($cidr, '/') === false) {
            return [self::ip2int($cidr), 32];
        }
        [$ip, $p] = explode('/', $cidr, 2);
        if (!ctype_digit($p)) {
            throw new \InvalidArgumentException("Invalid prefix: $cidr");
        }
        return [self::ip2int($ip), (int)$p];
    }

    /** Address class / scope. */
    public static function classify(int $ip): string
    {
        $in = static fn(string $c): bool => self::contains($c, $ip);
        if ($in('0.0.0.0/8')) return 'This network (RFC 1122)';
        if ($in('10.0.0.0/8') || $in('172.16.0.0/12') || $in('192.168.0.0/16')) return 'Private (RFC 1918)';
        if ($in('100.64.0.0/10')) return 'Shared address space / CGNAT (RFC 6598)';
        if ($in('127.0.0.0/8')) return 'Loopback';
        if ($in('169.254.0.0/16')) return 'Link-local';
        if ($in('192.0.2.0/24') || $in('198.51.100.0/24') || $in('203.0.113.0/24')) return 'Documentation (RFC 5737)';
        if ($in('224.0.0.0/4')) return 'Multicast';
        if ($in('240.0.0.0/4')) return 'Reserved';
        return 'Public';
    }

    public static function contains(string $cidr, int $ip): bool
    {
        [$net, $p] = self::parseCidr($cidr);
        $mask = self::maskFromPrefix($p);
        return ($ip & $mask) === ($net & $mask);
    }

    // ---------- Subnet details ----------

    /** @return array<string,mixed> */
    public static function subnet(string $cidr): array
    {
        [$ip, $p] = self::parseCidr($cidr);
        $mask = self::maskFromPrefix($p);
        $net = $ip & $mask;
        $bcast = $net | (~$mask & 0xFFFFFFFF);
        $total = 1 << (32 - $p);
        if ($p >= 31) {
            $usable = $p === 32 ? 1 : 2;      // /32 host route, /31 point-to-point (RFC 3021)
            $first = $net;
            $last = $bcast;
        } else {
            $usable = $total - 2;
            $first = $net + 1;
            $last = $bcast - 1;
        }
        return [
            'cidr' => self::int2ip($net) . '/' . $p,
            'address' => self::int2ip($ip),
            'prefix' => $p,
            'network' => self::int2ip($net),
            'broadcast' => self::int2ip($bcast),
            'first_host' => self::int2ip($first),
            'last_host' => self::int2ip($last),
            'netmask' => self::int2ip($mask),
            'wildcard' => self::int2ip(~$mask & 0xFFFFFFFF),
            'total_addresses' => $total,
            'usable_hosts' => $usable,
            'type' => self::classify($net),
        ];
    }

    /** Convert a subnet mask or wildcard mask (or "/n") to all three notations. @return array<string,mixed> */
    public static function wildcard(string $input): array
    {
        $input = trim($input);
        if ($input !== '' && $input[0] === '/') {
            $p = (int)substr($input, 1);
        } elseif (preg_match('/^\d+$/', $input)) {
            $p = (int)$input;
        } else {
            $p = self::prefixFromMask($input);
            if ($p === null) {
                // maybe it is a wildcard mask (inverted)
                $inv = self::int2ip((~self::ip2int($input)) & 0xFFFFFFFF);
                $p = self::prefixFromMask($inv);
                if ($p === null) {
                    throw new \InvalidArgumentException("Not a contiguous subnet or wildcard mask: $input");
                }
            }
        }
        $mask = self::maskFromPrefix($p);
        return [
            'prefix' => $p,
            'netmask' => self::int2ip($mask),
            'wildcard' => self::int2ip(~$mask & 0xFFFFFFFF),
            'addresses' => 1 << (32 - $p),
        ];
    }

    // ---------- Ranges ----------

    /** Minimal list of CIDR blocks that exactly covers start-end. @return string[] */
    public static function rangeToCidrs(string $start, string $end): array
    {
        $a = self::ip2int($start);
        $b = self::ip2int($end);
        if ($a > $b) {
            throw new \InvalidArgumentException('Start address is after the end address');
        }
        $out = [];
        while ($a <= $b) {
            $size = $a === 0 ? 32 : min(self::trailingZeros($a), 32);
            while ($size > 0 && ($a + (1 << $size) - 1) > $b) {
                $size--;
            }
            $out[] = self::int2ip($a) . '/' . (32 - $size);
            $a += 1 << $size;
        }
        return $out;
    }

    /** Smallest single CIDR that contains the whole range. */
    public static function smallestContaining(string $start, string $end): string
    {
        $a = self::ip2int($start);
        $b = self::ip2int($end);
        if ($a > $b) {
            throw new \InvalidArgumentException('Start address is after the end address');
        }
        $p = 32;
        while ($p > 0 && (($a & self::maskFromPrefix($p)) !== ($b & self::maskFromPrefix($p)))) {
            $p--;
        }
        return self::int2ip($a & self::maskFromPrefix($p)) . '/' . $p;
    }

    private static function trailingZeros(int $v): int
    {
        $n = 0;
        while (($v & 1) === 0 && $n < 32) {
            $v >>= 1;
            $n++;
        }
        return $n;
    }

    // ---------- VLSM ----------

    /**
     * Allocate subnets for host counts inside a parent network, largest first.
     * @param int[] $hosts usable hosts needed per subnet
     * @return array<int,array<string,mixed>>
     */
    public static function vlsm(string $parent, array $hosts): array
    {
        [$ip, $pp] = self::parseCidr($parent);
        $base = $ip & self::maskFromPrefix($pp);
        $end = $base + (1 << (32 - $pp)) - 1;
        $req = [];
        foreach ($hosts as $i => $h) {
            $h = (int)$h;
            if ($h < 1) {
                throw new \InvalidArgumentException('Host counts must be at least 1');
            }
            $req[] = ['i' => $i, 'hosts' => $h];
        }
        usort($req, static fn($x, $y) => $y['hosts'] <=> $x['hosts'] ?: $x['i'] <=> $y['i']);
        $cursor = $base;
        $out = [];
        foreach ($req as $r) {
            $need = $r['hosts'] + 2;
            $size = 4;
            while ($size < $need) {
                $size <<= 1;
            }
            $prefix = 32 - (int)log($size, 2);
            if ($cursor % $size !== 0) {
                $cursor += $size - ($cursor % $size);
            }
            if ($cursor + $size - 1 > $end) {
                throw new \RuntimeException("Not enough space in $parent for " . $r['hosts'] . ' hosts');
            }
            $s = self::subnet(self::int2ip($cursor) . '/' . $prefix);
            $s['requested_hosts'] = $r['hosts'];
            $s['unused_hosts'] = $s['usable_hosts'] - $r['hosts'];
            $out[] = $s;
            $cursor += $size;
        }
        return $out;
    }

    // ---------- IPv6 ----------

    /** @return string 16-byte binary */
    private static function v6bin(string $addr): string
    {
        $b = @inet_pton($addr);
        if ($b === false || strlen($b) !== 16) {
            throw new \InvalidArgumentException("Invalid IPv6 address: $addr");
        }
        return $b;
    }

    private static function v6str(string $bin): string
    {
        return inet_ntop($bin);
    }

    /**
     * Split an IPv6 prefix into longer prefixes.
     * @return array{parent:string,new_prefix:int,total:string,subnets:string[]}
     */
    public static function ipv6Split(string $parent, int $newPrefix, int $limit = 16): array
    {
        if (strpos($parent, '/') === false) {
            throw new \InvalidArgumentException('Use the form 2001:db8::/32');
        }
        [$addr, $p] = explode('/', $parent, 2);
        $p = (int)$p;
        if ($p < 0 || $p > 128 || $newPrefix < $p || $newPrefix > 128) {
            throw new \InvalidArgumentException('New prefix must be between the parent prefix and 128');
        }
        $bin = self::v6bin($addr);
        // zero the host bits of the parent
        $bits = '';
        foreach (str_split($bin) as $ch) {
            $bits .= str_pad(decbin(ord($ch)), 8, '0', STR_PAD_LEFT);
        }
        $bits = substr($bits, 0, $p) . str_repeat('0', 128 - $p);
        $diff = $newPrefix - $p;
        $total = self::pow2($diff);
        $count = $diff >= 31 ? $limit : min($limit, 1 << $diff);
        $subs = [];
        for ($i = 0; $i < $count; $i++) {
            $field = $diff === 0 ? '' : str_pad(decbin($i), $diff, '0', STR_PAD_LEFT);
            $b = substr($bits, 0, $p) . $field . str_repeat('0', 128 - $newPrefix);
            $raw = '';
            for ($k = 0; $k < 128; $k += 8) {
                $raw .= chr(bindec(substr($b, $k, 8)));
            }
            $subs[] = self::v6str($raw) . '/' . $newPrefix;
        }
        return [
            'parent' => self::v6str(self::v6binFromBits($bits)) . '/' . $p,
            'new_prefix' => $newPrefix,
            'total' => $total,
            'subnets' => $subs,
        ];
    }

    private static function v6binFromBits(string $bits): string
    {
        $raw = '';
        for ($k = 0; $k < 128; $k += 8) {
            $raw .= chr(bindec(substr($bits, $k, 8)));
        }
        return $raw;
    }

    /** 2^n as an exact decimal string. */
    public static function pow2(int $n): string
    {
        $digits = [1]; // little-endian decimal digits
        for ($i = 0; $i < $n; $i++) {
            $carry = 0;
            foreach ($digits as $k => $d) {
                $d = $d * 2 + $carry;
                $digits[$k] = $d % 10;
                $carry = intdiv($d, 10);
            }
            if ($carry) {
                $digits[] = $carry;
            }
        }
        return implode('', array_reverse($digits));
    }
}
