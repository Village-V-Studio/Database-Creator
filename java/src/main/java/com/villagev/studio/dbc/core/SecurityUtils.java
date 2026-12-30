package com.villagev.studio.dbc.core;

import java.io.File;
import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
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
                if (aclView != null) {
                    List<UserPrincipal> principals = new ArrayList<>();
                    UserPrincipal owner = Files.getOwner(path);
                    if (owner != null) {
                        principals.add(owner);
                    }
                    String currentUser = System.getProperty("user.name");
                    if (currentUser != null && !currentUser.isBlank()) {
                        try {
                            UserPrincipal userPrincipal = path.getFileSystem()
                                    .getUserPrincipalLookupService()
                                    .lookupPrincipalByName(currentUser);
                            if (userPrincipal != null && !principals.contains(userPrincipal)) {
                                principals.add(userPrincipal);
                            }
                        } catch (Exception ignored) {
                        }
                    }
                    List<AclEntry> entries = new ArrayList<>(principals.size());
                    for (UserPrincipal principal : principals) {
                        AclEntry.Builder b = AclEntry.newBuilder()
                                .setType(AclEntryType.ALLOW)
                                .setPrincipal(principal)
                                .setPermissions(EnumSet.allOf(AclEntryPermission.class));
                        if (isDir) {
                            b.setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT);
                        }
                        entries.add(b.build());
                    }
                    if (!entries.isEmpty()) {
                        aclView.setAcl(entries);
                    }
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
        String defaultTmp = System.getProperty("java.io.tmpdir", "/tmp");
        Path baseTmp = Paths.get(defaultTmp);
        if (!BinaryManager.isWindows()) {
            Path posixTmp = Paths.get("/tmp");
            if (Files.isDirectory(posixTmp) && !Files.isSymbolicLink(posixTmp)
                    && posixTmp.toString().length() < baseTmp.toString().length()) {
                baseTmp = posixTmp;
            }
        }
        Path tmpRunDir = baseTmp.resolve("dbc_" + safeUser);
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
        Path fallback = tmpRunDir.resolve(fileName).toAbsolutePath();
        if (fallback.toString().length() <= 96) {
            return fallback;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String digest = HexFormat.of().formatHex(md.digest(dbName.getBytes(StandardCharsets.UTF_8)))
                    .substring(0, 16);
            return tmpRunDir.resolve("dbc_" + port + "_" + digest + ".sock").toAbsolutePath();
        } catch (Exception e) {
            throw new IOException("Failed to hash database name for socket path", e);
        }
    }

    public static void writeMyCnf(Path cnfPath, char[] password) throws IOException {
        writeMyCnf(cnfPath, password, null, true);
    }

    public static void writeMyCnf(Path cnfPath, char[] password, Path sslCa, boolean verifyServerCert)
            throws IOException {
        try (Writer writer = Files.newBufferedWriter(cnfPath, StandardCharsets.UTF_8)) {
            writer.write("[client]\n");
            if (password != null && password.length > 0) {
                writer.write("password=\"");
                appendCnfEscaped(writer, password);
                writer.write("\"\n");
            }
            if (sslCa != null) {
                writer.write("ssl-ca=\"");
                appendCnfEscaped(writer, sslCa.toAbsolutePath().normalize().toString().toCharArray());
                writer.write("\"\n");
                if (!verifyServerCert) {
                    writer.write("ssl-verify-server-cert=0\n");
                }
            }
        }
    }

    private static void appendCnfEscaped(Writer writer, char[] value) throws IOException {
        for (char c : value) {
            switch (c) {
                case '\\' -> writer.write("\\\\");
                case '"' -> writer.write("\\\"");
                case '\n' -> writer.write("\\n");
                case '\r' -> writer.write("\\r");
                default -> writer.write(c);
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
