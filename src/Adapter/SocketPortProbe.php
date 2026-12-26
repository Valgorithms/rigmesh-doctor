<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

use Valgorithms\Rigmesh\Doctor\Dto\PortProbeResult;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;

/**
 * Probes loopback TCP/UDP port availability.
 * Uses ext-sockets when available (avoids PHP 8.6 stream fclose() ~512ms stall per TCP socket on Windows)
 * with SO_EXCLUSIVEADDRUSE / SO_REUSEADDR=0, falling back to stream_socket_server().
 */
final class SocketPortProbe implements PortProbeInterface
{
    private readonly OsEnvironment $osEnv;

    public function __construct(?OsEnvironment $osEnv = null)
    {
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
    }

    public function probe(string $protocol, int $port): PortProbeResult
    {
        $proto = strtolower(trim($protocol));
        if ($proto !== 'tcp' && $proto !== 'udp') {
            return new PortProbeResult($proto, $port, false, 'Unsupported protocol.');
        }
        if ($port < 1 || $port > 65535) {
            return new PortProbeResult($proto, $port, false, 'Port out of valid range.');
        }

        if (function_exists('socket_create') && function_exists('socket_bind') && function_exists('socket_close')) {
            return $this->probeViaExtSockets($proto, $port);
        }

        return $this->probeViaStreamSocket($proto, $port);
    }

    private function probeViaExtSockets(string $proto, int $port): PortProbeResult
    {
        $type = $proto === 'tcp' ? SOCK_STREAM : SOCK_DGRAM;
        $solProto = $proto === 'tcp' ? SOL_TCP : SOL_UDP;
        $socket = @socket_create(AF_INET, $type, $solProto);
        if ($socket === false) {
            return $this->probeViaStreamSocket($proto, $port);
        }

        try {
            if ($this->osEnv === OsEnvironment::Windows && defined('SO_EXCLUSIVEADDRUSE')) {
                @socket_set_option($socket, SOL_SOCKET, constant('SO_EXCLUSIVEADDRUSE'), 1);
            } elseif ($this->osEnv === OsEnvironment::Windows) {
                @socket_set_option($socket, SOL_SOCKET, SO_REUSEADDR, 0);
            }

            if (@socket_bind($socket, '127.0.0.1', $port)) {
                return new PortProbeResult($proto, $port, true, null, 'loopback');
            }

            $errno = socket_last_error($socket);
            $errstr = trim((string) socket_strerror($errno));
            $reason = $errstr !== '' ? $errstr : "Bind failed (code {$errno})";

            return new PortProbeResult($proto, $port, false, $reason, 'loopback');
        } finally {
            socket_close($socket);
        }
    }

    private function probeViaStreamSocket(string $proto, int $port): PortProbeResult
    {
        $uri = "{$proto}://127.0.0.1:{$port}";
        $flags = $proto === 'tcp'
            ? STREAM_SERVER_BIND | STREAM_SERVER_LISTEN
            : STREAM_SERVER_BIND;

        $context = $this->osEnv === OsEnvironment::Windows
            ? stream_context_create(['socket' => ['so_reuseaddr' => false]])
            : null;

        $errno = 0;
        $errstr = '';
        $socket = $context !== null
            ? @stream_socket_server($uri, $errno, $errstr, $flags, $context)
            : @stream_socket_server($uri, $errno, $errstr, $flags);

        if (is_resource($socket)) {
            fclose($socket);

            return new PortProbeResult($proto, $port, true, null, 'loopback');
        }

        $reason = trim($errstr) !== '' ? trim($errstr) : "Bind failed (code {$errno})";

        return new PortProbeResult($proto, $port, false, $reason, 'loopback');
    }
}
