package com.villagev.studio.dbc.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.stream.Stream;
import com.villagev.studio.dbc.config.DatabaseConfig;
import com.villagev.studio.dbc.config.Manager;

public class TrashManager {
    public static final int RETENTION_DAYS = 7;
    private static final long RETENTION_SECONDS = RETENTION_DAYS * 24L * 60L * 60L;
    public static final String META_FILE_NAME = ".dbc_trash_meta";
    public static final String CONFIG_BACKUP_NAME = "config_backup.toml";

    private final Path databasesDir;
    private final Path trashDir;

    public TrashManager() {
        this(Path.of("databases"), Path.of("trash"));
    }

    public TrashManager(Path databasesDir, Path trashDir) {
        this.databasesDir = databasesDir.toAbsolutePath().normalize();
        this.trashDir = trashDir.toAbsolutePath().normalize();
    }

    public Path getTrashDir() {
        return trashDir;
    }

    public enum DeleteOutcome {
        MOVED_TO_TRASH,
        PERMANENTLY_DELETED,
        NO_DATA_DIR
    }

    public record DeleteResult(DeleteOutcome outcome, Path trashPath) {
    }

    public DeleteResult deleteDatabaseData(String dbName, DatabaseConfig oldConfig, boolean permanent)
            throws IOException {
        if (dbName == null || dbName.length() > 64 || !dbName.matches("^[a-zA-Z0-9_-]+$")) {
            throw new IllegalArgumentException("Invalid database name: " + dbName);
        }

        Path dataDir = databasesDir.resolve(dbName).normalize();
        if (!dataDir.getParent().equals(databasesDir)) {
            throw new SecurityException("Refusing to operate outside databases directory: " + dataDir);
        }
        if (Files.isSymbolicLink(dataDir)) {
            throw new SecurityException("Refusing to follow symlinked database directory: " + dataDir);
        }
        if (!Files.exists(dataDir)) {
            return new DeleteResult(DeleteOutcome.NO_DATA_DIR, null);
        }

        if (permanent) {
            deleteRecursivelyWithRetry(dataDir);
            return new DeleteResult(DeleteOutcome.PERMANENTLY_DELETED, null);
        }

        Files.createDirectories(trashDir);
        SecurityUtils.secureDirectory(trashDir);

        String dateStr = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss"));
        Path destDir = trashDir.resolve(dbName + "_" + dateStr).normalize();
        int counter = 1;
        while (Files.exists(destDir)) {
            destDir = trashDir.resolve(dbName + "_" + dateStr + "_" + counter).normalize();
            counter++;
        }
        if (!destDir.getParent().equals(trashDir)) {
            throw new SecurityException("Invalid trash destination path: " + destDir);
        }

        moveDirectoryWithRetry(dataDir, destDir);
        SecurityUtils.secureDirectory(destDir);

        long nowEpoch = Instant.now().getEpochSecond();
        long expiresAt = nowEpoch + RETENTION_SECONDS;
        String metaContent = "db_name=" + dbName + "\n"
                + "deleted_at=" + nowEpoch + "\n"
                + "expires_at=" + expiresAt + "\n";
        Path metaFile = destDir.resolve(META_FILE_NAME);
        Files.writeString(metaFile, metaContent, StandardCharsets.UTF_8);
        SecurityUtils.secureFile(metaFile);

        if (oldConfig != null) {
            Path cfgBackup = destDir.resolve(CONFIG_BACKUP_NAME);
            Files.writeString(
                    cfgBackup,
                    Manager.formatDatabaseArchiveToml(dbName, oldConfig),
                    StandardCharsets.UTF_8);
            SecurityUtils.secureFile(cfgBackup);
        }

        return new DeleteResult(DeleteOutcome.MOVED_TO_TRASH, destDir);
    }

    public int cleanupExpiredTrash() {
        return cleanupExpiredTrash(Instant.now().getEpochSecond());
    }

    public int cleanupExpiredTrash(long nowEpochSeconds) {
        if (!Files.isDirectory(trashDir) || Files.isSymbolicLink(trashDir)) {
            return 0;
        }
        int deletedCount = 0;
        try (Stream<Path> entries = Files.list(trashDir)) {
            List<Path> children = entries.toList();
            for (Path child : children) {
                Path normalized = child.toAbsolutePath().normalize();
                if (!normalized.getParent().equals(trashDir)) {
                    continue;
                }
                if (Files.isSymbolicLink(normalized) || !Files.isDirectory(normalized)) {
                    continue;
                }
                String dirName = normalized.getFileName().toString();
                if (dirName.startsWith(".staging_")) {
                    try {
                        long mtime = Files.getLastModifiedTime(normalized, LinkOption.NOFOLLOW_LINKS)
                                .toInstant().getEpochSecond();
                        if (nowEpochSeconds - mtime >= 3600L) {
                            deleteRecursivelyWithRetry(normalized);
                        }
                    } catch (Exception ignored) {
                    }
                    continue;
                }
                if (dirName.startsWith(".")) {
                    continue;
                }
                long expiresAt = resolveExpiresAt(normalized);
                if (nowEpochSeconds >= expiresAt) {
                    try {
                        deleteRecursivelyWithRetry(normalized);
                        System.out.println("[TRASH] Permanently deleted expired database archive: "
                                + normalized.getFileName());
                        deletedCount++;
                    } catch (Exception e) {
                        System.err.println("[TRASH] Warning: failed to delete expired archive '"
                                + normalized.getFileName() + "': " + e.getMessage());
                    }
                }
            }
        } catch (Exception e) {
            LogManager.debug("Trash cleanup scan failed: " + e.getMessage());
        }
        return deletedCount;
    }

    public int countTrashItems() {
        if (!Files.isDirectory(trashDir) || Files.isSymbolicLink(trashDir)) {
            return 0;
        }
        try (Stream<Path> entries = Files.list(trashDir)) {
            return (int) entries
                    .filter(p -> !Files.isSymbolicLink(p) && Files.isDirectory(p)
                            && !p.getFileName().toString().startsWith("."))
                    .count();
        } catch (Exception e) {
            return 0;
        }
    }

    private long resolveExpiresAt(Path trashEntryDir) {
        Path metaFile = trashEntryDir.resolve(META_FILE_NAME);
        if (Files.isRegularFile(metaFile) && !Files.isSymbolicLink(metaFile)) {
            try {
                List<String> lines = Files.readAllLines(metaFile, StandardCharsets.UTF_8);
                Long deletedAt = null;
                Long expiresAt = null;
                for (String line : lines) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("expires_at=")) {
                        expiresAt = Long.parseLong(trimmed.substring("expires_at=".length()).trim());
                    } else if (trimmed.startsWith("deleted_at=")) {
                        deletedAt = Long.parseLong(trimmed.substring("deleted_at=".length()).trim());
                    }
                }
                if (expiresAt != null) {
                    return expiresAt;
                }
                if (deletedAt != null) {
                    return deletedAt + RETENTION_SECONDS;
                }
            } catch (Exception ignored) {
            }
        }
        try {
            long lastModSec = Files.getLastModifiedTime(trashEntryDir, LinkOption.NOFOLLOW_LINKS)
                    .toInstant().getEpochSecond();
            return lastModSec + RETENTION_SECONDS;
        } catch (Exception e) {
            return Long.MAX_VALUE;
        }
    }

    private static void moveDirectoryWithRetry(Path source, Path target) throws IOException {
        IOException lastEx = null;
        Path staging = target.getParent().resolve(".staging_" + target.getFileName() + "_" + ProcessHandle.current().pid());
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (IOException e) {
                lastEx = e;
                try {
                    deleteRecursively(staging);
                    copyDirectoryTree(source, staging);
                    Files.move(staging, target, StandardCopyOption.REPLACE_EXISTING);
                    deleteRecursively(source);
                    return;
                } catch (IOException fallbackEx) {
                    lastEx = fallbackEx;
                    try {
                        deleteRecursively(staging);
                    } catch (Exception ignored) {
                    }
                }
                try {
                    Thread.sleep(300L);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("Interrupted while moving database to trash", ie);
                }
            }
        }
        throw lastEx != null ? lastEx : new IOException("Failed to move directory to trash: " + source);
    }

    private static void deleteRecursivelyWithRetry(Path root) throws IOException {
        IOException lastEx = null;
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                deleteRecursively(root);
                return;
            } catch (IOException e) {
                lastEx = e;
                try {
                    Thread.sleep(300L);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("Interrupted while deleting directory", ie);
                }
            }
        }
        throw lastEx != null ? lastEx : new IOException("Failed to delete directory: " + root);
    }

    private static void copyDirectoryTree(Path source, Path target) throws IOException {
        Files.walkFileTree(source, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                Path destDir = target.resolve(source.relativize(dir));
                Files.createDirectories(destDir);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Path destFile = target.resolve(source.relativize(file));
                if (Files.isSymbolicLink(file)) {
                    Files.createSymbolicLink(destFile, Files.readSymbolicLink(file));
                } else {
                    Files.copy(file, destFile, StandardCopyOption.REPLACE_EXISTING, LinkOption.NOFOLLOW_LINKS);
                }
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        if (Files.isSymbolicLink(root) || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            Files.deleteIfExists(root);
            return;
        }
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.deleteIfExists(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException exc) throws IOException {
                if (exc != null) {
                    throw exc;
                }
                Files.deleteIfExists(dir);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
