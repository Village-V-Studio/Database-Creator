package com.villagev.studio.dbc.core;

import java.io.File;
import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Cross-platform filesystem permission, secure temp-file, socket-path, and escaping helpers.
 */
public final class SecurityUtils {
    private static final Set<PosixFilePermission> OWNER_FILE_PERMS = EnumSet.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE);

    private static final Set<PosixFilePermission> OWNER_DIR_PERMS = EnumSet.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE);

    private SecurityUtils() {
    }

    public static void secureFile(Path path) {
        securePath(path, false);
    }

    public static void secureDirectory(Path path) {
        securePath(path, true);
    }

    private static void securePath(Path path, boolean isDir) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try {
            Set<String> views = path.getFileSystem().supportedFileAttributeViews();
            if (views.contains("posix")) {
                Files.setPosixFilePermissions(path, isDir ? OWNER_DIR_PERMS : OWNER_FILE_PERMS);
            } else if (views.contains("acl")) {
                AclFileAttributeView aclView = Files.getFileAttributeView(path, AclFileAttributeView.class);
                UserPrincipal owner = Files.getOwner(path);
                if (aclView != null && owner != null) {
                    AclEntry entry = AclEntry.newBuilder()
                            .setType(AclEntryType.ALLOW)
                            .setPrincipal(owner)
                            .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                            .build();
                    aclView.setAcl(Collections.singletonList(entry));
                }
            } else {
                File f = path.toFile();
                f.setReadable(false, false);
                f.setReadable(true, true);
                f.setWritable(false, false);
                f.setWritable(true, true);
                if (isDir) {
                    f.setExecutable(false, false);
                    f.setExecutable(true, true);
                }
            }
        } catch (Exception e) {
            System.err.println("Warning: Failed to set strict permissions for " + path.getFileName() + ": " + e.getMessage());
        }
    }

    public static Path createSecureTempFile(String prefix, String suffix) throws IOException {
        Path runtimeDir = resolvePrivateRuntimeDir("tmp");
        Set<String> views = runtimeDir.getFileSystem().supportedFileAttributeViews();
        if (views.contains("posix")) {
            Path p = Files.createTempFile(runtimeDir, prefix, suffix,
                    PosixFilePermissions.asFileAttribute(OWNER_FILE_PERMS));
            p.toFile().deleteOnExit();
            return p;
        }
        Path p = Files.createTempFile(runtimeDir, prefix, suffix);
        secureFile(p);
        p.toFile().deleteOnExit();
        return p;
    }

    public static Path resolveUnixSocketPath(int port, String dbName) throws IOException {
        Path runDir = Paths.get(System.getProperty("user.home", "."), ".dbc", "run");
        if (Files.isSymbolicLink(runDir)) {
            throw new SecurityException("Refusing to use symlinked socket directory: " + runDir);
        }
        Files.createDirectories(runDir);
        secureDirectory(runDir);

        String fileName = "dbc_" + port + "_" + dbName + ".sock";
        Path candidate = runDir.resolve(fileName);
        if (candidate.toAbsolutePath().toString().length() <= 96) {
            return candidate.toAbsolutePath();
        }

        String safeUser = System.getProperty("user.name", "u").replaceAll("[^a-zA-Z0-9_-]", "_");
        Path tmpRunDir = Paths.get(System.getProperty("java.io.tmpdir", "/tmp"), "dbc_" + safeUser);
        if (Files.isSymbolicLink(tmpRunDir)) {
            throw new SecurityException("Refusing to use symlinked temp socket directory: " + tmpRunDir);
        }
        if (!Files.exists(tmpRunDir)) {
            Files.createDirectories(tmpRunDir);
        } else {
            UserPrincipal homeOwner = Files.getOwner(Paths.get(System.getProperty("user.home", ".")));
            UserPrincipal dirOwner = Files.getOwner(tmpRunDir);
            if (!homeOwner.equals(dirOwner)) {
                throw new SecurityException("Temp socket directory is not owned by current user: " + tmpRunDir);
            }
        }
        secureDirectory(tmpRunDir);
        return tmpRunDir.resolve(fileName).toAbsolutePath();
    }

    public static void writeMyCnf(Path cnfPath, char[] password) throws IOException {
        try (Writer writer = Files.newBufferedWriter(cnfPath, StandardCharsets.UTF_8)) {
            writer.write("[client]\n");
            if (password != null && password.length > 0) {
                writer.write("password=\"");
                for (char c : password) {
                    switch (c) {
                        case '\\' -> writer.write("\\\\");
                        case '"' -> writer.write("\\\"");
                        case '\n' -> writer.write("\\n");
                        case '\r' -> writer.write("\\r");
                        default -> writer.write(c);
                    }
                }
                writer.write("\"\n");
            }
        }
    }

    public static void appendSqlEscaped(Appendable out, char[] chars) throws IOException {
        if (chars == null) {
            return;
        }
        for (char c : chars) {
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '\'' -> out.append("''");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\0' -> out.append("\\0");
                default -> out.append(c);
            }
        }
    }

    public static String mysqlNativePasswordHash(char[] password) {
        if (password == null || password.length == 0) {
            return "";
        }
        java.nio.CharBuffer cb = java.nio.CharBuffer.wrap(password);
        java.nio.ByteBuffer bb = StandardCharsets.UTF_8.encode(cb);
        byte[] pwBytes = new byte[bb.remaining()];
        bb.get(pwBytes);
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] stage1 = sha1.digest(pwBytes);
            sha1.reset();
            byte[] stage2 = sha1.digest(stage1);
            StringBuilder hex = new StringBuilder(41);
            hex.append('*');
            for (byte b : stage2) {
                hex.append(String.format("%02X", b & 0xFF));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        } finally {
            Arrays.fill(pwBytes, (byte) 0);
        }
    }

    private static Path resolvePrivateRuntimeDir(String subDir) throws IOException {
        Path dir = Paths.get(System.getProperty("user.home", "."), ".dbc", subDir);
        try {
            if (Files.isSymbolicLink(dir)) {
                throw new IOException("Symlinked runtime directory: " + dir);
            }
            Files.createDirectories(dir);
            secureDirectory(dir);
            return dir;
        } catch (Exception e) {
            Path fallback = Paths.get("databases", "." + subDir);
            Files.createDirectories(fallback);
            secureDirectory(fallback);
            return fallback;
        }
    }
}
