<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

interface FilesystemInspectorInterface
{
    /**
     * Returns true if path is a symlink or Windows NTFS junction/reparse point,
     * or if reparse detection fails closed on Windows.
     */
    public function isSymlinkOrJunction(string $path): bool;

    /**
     * Removes only the symlink/junction link itself without traversing its target.
     */
    public function unlinkJunctionOrSymlink(string $path): bool;

    /**
     * Recursively deletes a directory tree without ever following symlinks or junctions.
     * Fails closed (returns false) if reparse inspection fails.
     */
    public function removeDirectorySafely(string $path): bool;
}
