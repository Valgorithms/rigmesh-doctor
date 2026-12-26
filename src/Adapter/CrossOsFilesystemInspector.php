<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ProcOpenCommandRunner;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;

/**
 * Safe cross-OS filesystem inspector handling Windows NTFS junctions/reparse points.
 *
 * Security invariants:
 * - Paths passed to PowerShell are always UTF-8 base64-encoded (zero string interpolation).
 * - Windows reparse scans fail closed (refuse recursion/deletion on any error).
 * - removeDirectorySafely() executes at most ONE batched PowerShell reparse scan per root.
 */
final class CrossOsFilesystemInspector implements FilesystemInspectorInterface
{
    private readonly CommandRunnerInterface $runner;
    private readonly OsEnvironment $osEnv;

    public function __construct(
        ?CommandRunnerInterface $runner = null,
        ?OsEnvironment $osEnv = null,
    ) {
        $this->runner = $runner ?? new ProcOpenCommandRunner();
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
    }

    public function isSymlinkOrJunction(string $path): bool
    {
        if ($this->isPhpLink($path)) {
            return true;
        }

        if ($this->osEnv !== OsEnvironment::Windows) {
            return false;
        }

        if (!file_exists($path)) {
            return false;
        }

        $reparse = $this->checkWindowsReparsePoint($path);

        // Fail closed: if PowerShell query fails/errors, treat path as potentially a reparse point
        // so callers refuse to recursively traverse or delete it.
        return $reparse !== false;
    }

    public function unlinkJunctionOrSymlink(string $path): bool
    {
        $phpLink = $this->isPhpLink($path);
        if (!$phpLink) {
            if ($this->osEnv !== OsEnvironment::Windows) {
                return false;
            }
            // Only unlink on Windows when PowerShell explicitly confirms ReparsePoint.
            if ($this->checkWindowsReparsePoint($path) !== true) {
                return false;
            }
        }

        if ($this->osEnv === OsEnvironment::Windows && @is_dir($path)) {
            return @rmdir($path);
        }

        return @unlink($path);
    }

    public function removeDirectorySafely(string $path): bool
    {
        if ($path === '' || (!file_exists($path) && !$this->isPhpLink($path))) {
            return false;
        }

        if ($this->isPhpLink($path)) {
            return false;
        }

        /** @var array<string, true> $reparseSet */
        $reparseSet = [];
        $rootForWalk = $path;
        if ($this->osEnv === OsEnvironment::Windows) {
            // Check root reparse BEFORE calling realpath() so a junction root is never dereferenced.
            $rootReparse = $this->checkWindowsReparsePoint($path);
            if ($rootReparse !== false) {
                return false;
            }
            $realRoot = realpath($path);
            if ($realRoot === false || !is_dir($realRoot)) {
                return false;
            }
            $scan = $this->scanWindowsReparsePoints($realRoot);
            if ($scan === null || $scan['root_is_reparse']) {
                // Fail closed: never traverse or delete if batched reparse scan failed.
                return false;
            }
            $reparseSet = $scan['children'];
            $rootForWalk = $realRoot;
        } elseif (!is_dir($rootForWalk)) {
            return false;
        }

        return $this->deleteTreeRecursive($rootForWalk, '', $reparseSet);
    }

    /**
     * @param array<string, true> $reparseSet Relative paths normalized with forward slashes (lowercased on Windows).
     */
    private function deleteTreeRecursive(string $dir, string $relativeDir, array $reparseSet): bool
    {
        $items = @scandir($dir);
        if (!is_array($items)) {
            return false;
        }

        foreach ($items as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $child = $dir . DIRECTORY_SEPARATOR . $entry;
            $rel = $relativeDir === '' ? $entry : $relativeDir . '/' . $entry;
            $normalizedRel = $this->normalizeRelativePath($rel);
            $isReparse = $this->isPhpLink($child) || isset($reparseSet[$normalizedRel]);

            if ($isReparse) {
                $removed = ($this->osEnv === OsEnvironment::Windows && @is_dir($child))
                    ? @rmdir($child)
                    : @unlink($child);
                if (!$removed) {
                    return false;
                }
                continue;
            }

            if (is_dir($child)) {
                if (!$this->deleteTreeRecursive($child, $rel, $reparseSet)) {
                    return false;
                }
            } else {
                if (!@unlink($child)) {
                    return false;
                }
            }
        }

        return @rmdir($dir);
    }

    private function isPhpLink(string $path): bool
    {
        // Note: on Windows, readlink() returns the path itself for regular files/dirs
        // (and may expand 8.3 short names on CI runners). Use is_link() here and rely on
        // the batched PowerShell ReparsePoint attribute scan for Windows NTFS junctions.
        return is_link($path);
    }

    /**
     * Queries a single path on Windows for FileAttributes::ReparsePoint using base64-encoded path input.
     * Returns true if reparse point, false if confirmed regular file/dir, or null on error.
     */
    private function checkWindowsReparsePoint(string $path): ?bool
    {
        $encoded = base64_encode($path);
        $script = "\$ErrorActionPreference='Stop';"
            . "\$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{$encoded}'));"
            . "\$a=[IO.File]::GetAttributes(\$p);"
            . "if((\$a -band [IO.FileAttributes]::ReparsePoint) -ne 0){'REPARSE'}else{'NORMAL'}";

        $result = $this->runner->run([
            'powershell',
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            $script,
        ]);

        if ($result->exitCode !== 0 || trim($result->stderr) !== '') {
            return null;
        }

        $out = strtoupper(trim($result->stdout));
        if ($out === 'REPARSE') {
            return true;
        }
        if ($out === 'NORMAL') {
            return false;
        }

        return null;
    }

    /**
     * Executes ONE batched PowerShell non-following BFS scan for a directory root and all
     * descendant reparse points, returning paths RELATIVE to $rootPath (immune to 8.3 short names).
     *
     * @return array{root_is_reparse: bool, children: array<string, true>}|null
     */
    private function scanWindowsReparsePoints(string $rootPath): ?array
    {
        $encoded = base64_encode($rootPath);
        $script = "\$ErrorActionPreference='Stop';"
            . "\$r=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{$encoded}'));"
            . "\$ra=[IO.File]::GetAttributes(\$r);"
            . "\$rootRep=((\$ra -band [IO.FileAttributes]::ReparsePoint) -ne 0);"
            . "\$children=New-Object System.Collections.Generic.List[string];"
            . "if(-not \$rootRep){"
            . "\$prefix=\$r.TrimEnd('\\','/')+([IO.Path]::DirectorySeparatorChar);"
            . "\$q=New-Object System.Collections.Generic.Queue[string];"
            . "\$q.Enqueue(\$r);"
            . "while(\$q.Count -gt 0){"
            . "\$cur=\$q.Dequeue();"
            . "foreach(\$entry in [IO.Directory]::EnumerateFileSystemEntries(\$cur)){"
            . "\$attr=[IO.File]::GetAttributes(\$entry);"
            . "\$isRep=((\$attr -band [IO.FileAttributes]::ReparsePoint) -ne 0);"
            . "\$rel=if(\$entry.StartsWith(\$prefix,[StringComparison]::OrdinalIgnoreCase)){\$entry.Substring(\$prefix.Length)}else{\$entry};"
            . "if(\$isRep){\$children.Add(\$rel.Replace('\\','/'))}"
            . "elseif((\$attr -band [IO.FileAttributes]::Directory) -ne 0){\$q.Enqueue(\$entry)}"
            . "}}};"
            . "[pscustomobject]@{root_is_reparse=\$rootRep;children=\$children.ToArray()}|ConvertTo-Json -Compress";

        $result = $this->runner->run([
            'powershell',
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            $script,
        ]);

        if ($result->exitCode !== 0 || trim($result->stderr) !== '') {
            return null;
        }

        $decoded = json_decode(trim($result->stdout), true);
        if (!is_array($decoded) || !array_key_exists('root_is_reparse', $decoded) || !is_bool($decoded['root_is_reparse'])) {
            return null;
        }

        $children = [];
        $rawChildren = $decoded['children'] ?? [];
        if (is_string($rawChildren) && $rawChildren !== '') {
            $rawChildren = [$rawChildren];
        }
        if (!is_array($rawChildren)) {
            return null;
        }

        foreach ($rawChildren as $item) {
            if (!is_string($item) || $item === '') {
                return null;
            }
            $children[$this->normalizeRelativePath($item)] = true;
        }

        return [
            'root_is_reparse' => $decoded['root_is_reparse'],
            'children' => $children,
        ];
    }

    private function normalizeRelativePath(string $path): string
    {
        $normalized = ltrim(rtrim(str_replace('\\', '/', $path), '/'), '/');

        return $this->osEnv === OsEnvironment::Windows ? strtolower($normalized) : $normalized;
    }
}
