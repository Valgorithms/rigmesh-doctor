<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

use Valgorithms\Rigmesh\Doctor\Dto\PortProbeResult;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;

/**
 * Probes loopback TCP/UDP port availability using built-in stream sockets.
 * On Windows, sets so_reuseaddr=false so SO_REUSEADDR never masks an already-bound port.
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
