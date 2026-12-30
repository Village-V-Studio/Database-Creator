package com.villagev.studio.dbc.config;

import java.io.File;
import java.io.IOException;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import com.villagev.studio.dbc.core.SecurityUtils;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.dataformat.toml.TomlMapper;

public class Manager {
    private static final String CONFIG_FILE_NAME = "config.toml";
    private final ObjectMapper tomlMapper;
    private final Object configLock = new Object();
    private volatile AppConfig currentConfig;

    public Manager() {
        this.tomlMapper = TomlMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
    }

    public boolean loadConfig() {
        synchronized (configLock) {
            File configFile = new File(CONFIG_FILE_NAME);
            if (!configFile.exists()) {
                createDefaultConfig(configFile);
            }
            if (configFile.exists()) {
                SecurityUtils.secureFile(configFile.toPath());
            }
            try {
                this.currentConfig = tomlMapper.readValue(configFile, AppConfig.class);
                System.out.println("Configuration loaded successfully.");
                return true;
            } catch (Exception e) {
                System.err.println("Failed to load configuration file: " + e.getMessage());
                if (this.currentConfig == null) {
                    System.err.println("Critical error during initial startup. Shutting down.");
                    System.exit(1);
                } else {
                    System.err.println("Keeping the previous configuration.");
                }
                return false;
            }
        }
    }

    public record TargetedReloadResult(AppConfig config, List<String> resolvedNames) {
    }

    public TargetedReloadResult reloadForTargets(String rawTargets) {
        synchronized (configLock) {
            File configFile = new File(CONFIG_FILE_NAME);
            if (!configFile.exists()) {
                createDefaultConfig(configFile);
            }
            if (configFile.exists()) {
                SecurityUtils.secureFile(configFile.toPath());
            }
            AppConfig diskConfig;
            try {
                diskConfig = tomlMapper.readValue(configFile, AppConfig.class);
            } catch (Exception e) {
                System.err.println("Failed to load configuration file: " + e.getMessage());
                if (this.currentConfig == null) {
                    System.err.println("Critical error during initial startup. Shutting down.");
                    System.exit(1);
                } else {
                    System.err.println("Keeping the previous configuration.");
                }
                return null;
            }

            if (this.currentConfig == null) {
                this.currentConfig = diskConfig;
                System.out.println("Configuration loaded successfully.");
                List<String> resolvedInitial = new ArrayList<>();
                if (rawTargets != null) {
                    for (String raw : rawTargets.split(",")) {
                        String name = raw.trim();
                        if (name.isEmpty() || resolvedInitial.contains(name)) {
                            continue;
                        }
                        if (diskConfig.getDatabases().containsKey(name)) {
                            resolvedInitial.add(name);
                        } else {
                            System.out.println("Database '" + name + "' not found in config. Skipping.");
                        }
                    }
                }
                return new TargetedReloadResult(this.currentConfig, resolvedInitial);
            }

            List<String> resolved = new ArrayList<>();
            if (rawTargets != null) {
                for (String raw : rawTargets.split(",")) {
                    String name = raw.trim();
                    if (name.isEmpty() || resolved.contains(name)) {
                        continue;
                    }
                    if (this.currentConfig.getDatabases().containsKey(name)
                            || diskConfig.getDatabases().containsKey(name)) {
                        resolved.add(name);
                    } else {
                        System.out.println("Database '" + name + "' not found in config. Skipping.");
                    }
                }
            }

            var mergedDbs = new LinkedHashMap<>(this.currentConfig.getDatabases());
            for (String name : resolved) {
                if (diskConfig.getDatabases().containsKey(name)) {
                    mergedDbs.put(name, diskConfig.getDatabases().get(name));
                } else {
                    mergedDbs.remove(name);
                }
            }

            AppConfig merged = new AppConfig();
            merged.setTimeZone(diskConfig.getTimeZone());
            merged.setLogLevel(diskConfig.getLogLevel());
            merged.setLogs(diskConfig.isLogs());
            merged.setBackupType(diskConfig.getBackupType());
            merged.setPassword(diskConfig.getPassword());
            merged.setGoogleDrive(diskConfig.getGoogleDrive());
            merged.setServer(diskConfig.getServer());
            merged.setDatabases(mergedDbs);

            this.currentConfig = merged;
            System.out.println("Configuration loaded successfully.");
            return new TargetedReloadResult(merged, resolved);
        }
    }

    public AppConfig peekDiskConfig() throws IOException {
        synchronized (configLock) {
            File configFile = new File(CONFIG_FILE_NAME);
            if (!configFile.exists()) {
                return null;
            }
            String content = Files.readString(configFile.toPath(), StandardCharsets.UTF_8);
            return tomlMapper.readValue(content, AppConfig.class);
        }
    }

    public boolean addDatabase(String name, DatabaseConfig dbConfig) {
        synchronized (configLock) {
            try {
                File configFile = new File(CONFIG_FILE_NAME);
                if (!configFile.exists()) {
                    createDefaultConfig(configFile);
                }
                String existing = Files.readString(configFile.toPath(), StandardCharsets.UTF_8);
                AppConfig parsedExisting = tomlMapper.readValue(existing, AppConfig.class);
                if (parsedExisting.getDatabases().containsKey(name)) {
                    System.err.println("Database '" + name + "' already exists in " + CONFIG_FILE_NAME + ".");
                    return false;
                }

                String section = formatDatabaseToml(name, dbConfig);
                String trimmed = existing.replaceAll("[ \\t\\r\\n]+$", "");
                String updated = trimmed.isEmpty() ? section : (trimmed + "\n\n" + section);

                AppConfig parsedUpdated = tomlMapper.readValue(updated, AppConfig.class);
                if (!parsedUpdated.getDatabases().containsKey(name)) {
                    throw new IOException("Validation failed: newly added database was not parsed from config.");
                }

                writeConfigAtomically(configFile.toPath(), updated);
                if (this.currentConfig == null) {
                    this.currentConfig = parsedUpdated;
                } else {
                    var dbs = new LinkedHashMap<>(this.currentConfig.getDatabases());
                    dbs.put(name, parsedUpdated.getDatabases().get(name));
                    this.currentConfig.setDatabases(dbs);
                }
                return true;
            } catch (Exception e) {
                System.err.println("Failed to add database '" + name + "' to " + CONFIG_FILE_NAME + ": " + e.getMessage());
                return false;
            }
        }
    }

    public boolean removeDatabase(String name) {
        synchronized (configLock) {
            try {
                File configFile = new File(CONFIG_FILE_NAME);
                if (!configFile.exists()) {
                    System.err.println("Configuration file " + CONFIG_FILE_NAME + " does not exist.");
                    return false;
                }
                String existing = Files.readString(configFile.toPath(), StandardCharsets.UTF_8);
                tomlMapper.readValue(existing, AppConfig.class);
                String updated = removeDatabaseSectionFromToml(existing, name);

                AppConfig parsedUpdated = tomlMapper.readValue(updated, AppConfig.class);
                if (parsedUpdated.getDatabases().containsKey(name)) {
                    throw new IOException("Could not cleanly remove [database." + name + "] from " + CONFIG_FILE_NAME
                            + ". Please check if it is defined using inline table syntax.");
                }

                writeConfigAtomically(configFile.toPath(), updated);
                if (this.currentConfig == null) {
                    this.currentConfig = parsedUpdated;
                } else {
                    var dbs = new LinkedHashMap<>(this.currentConfig.getDatabases());
                    dbs.remove(name);
                    this.currentConfig.setDatabases(dbs);
                }
                return true;
            } catch (Exception e) {
                System.err.println("Failed to remove database '" + name + "' from " + CONFIG_FILE_NAME + ": "
                        + e.getMessage());
                return false;
            }
        }
    }

    public boolean updateDatabase(String name, DatabaseConfig dbConfig) {
        synchronized (configLock) {
            try {
                File configFile = new File(CONFIG_FILE_NAME);
                if (!configFile.exists()) {
                    System.err.println("Configuration file " + CONFIG_FILE_NAME + " does not exist.");
                    return false;
                }
                String existing = Files.readString(configFile.toPath(), StandardCharsets.UTF_8);
                AppConfig parsedExisting = tomlMapper.readValue(existing, AppConfig.class);
                if (!parsedExisting.getDatabases().containsKey(name)) {
                    System.err.println("Database '" + name + "' does not exist in " + CONFIG_FILE_NAME + ".");
                    return false;
                }

                String section = formatDatabaseToml(name, dbConfig);
                String updated = replaceDatabaseSectionInToml(existing, name, section);

                AppConfig parsedUpdated = tomlMapper.readValue(updated, AppConfig.class);
                if (!parsedUpdated.getDatabases().containsKey(name)) {
                    throw new IOException("Validation failed: updated database '" + name
                            + "' was not parsed from config.");
                }

                writeConfigAtomically(configFile.toPath(), updated);
                if (this.currentConfig == null) {
                    this.currentConfig = parsedUpdated;
                } else {
                    var dbs = new LinkedHashMap<>(this.currentConfig.getDatabases());
                    dbs.put(name, parsedUpdated.getDatabases().get(name));
                    this.currentConfig.setDatabases(dbs);
                }
                return true;
            } catch (Exception e) {
                System.err.println("Failed to update database '" + name + "' in " + CONFIG_FILE_NAME + ": "
                        + e.getMessage());
                return false;
            }
        }
    }

    public static String formatDatabaseToml(String name, DatabaseConfig db) {
        StringBuilder sb = new StringBuilder();
        sb.append("[database.").append(name).append("]\n");
        sb.append("engine = \"").append(escapeTomlBasicString(db.getEngine())).append("\"\n");
        sb.append("ip = \"").append(escapeTomlBasicString(db.getIp())).append("\"\n");
        sb.append("port = ").append(db.getPort()).append("\n");
        sb.append("username = \"").append(escapeTomlBasicString(db.getUsername())).append("\"\n");
        sb.append("password = \"");
        appendEscapedTomlChars(sb, db.getPassword());
        sb.append("\"\n");
        sb.append("auto-start = ").append(db.isAutoStart()).append("\n");
        sb.append("auto-backup = ").append(db.isAutoBackup()).append("\n");
        sb.append("backup-interval = ").append(db.getBackupInterval()).append("\n");
        sb.append("max-local-backups = ").append(db.getMaxLocalBackups()).append("\n");
        sb.append("allowed-hosts = \"").append(escapeTomlBasicString(db.getAllowedHosts())).append("\"\n");
        sb.append("ssl = ").append(db.isSsl()).append("\n");
        sb.append("tls-version = \"").append(escapeTomlBasicString(db.getTlsVersion())).append("\"\n");
        sb.append("require-secure-transport = ").append(db.isRequireSecureTransport()).append("\n");
        sb.append("require-x509 = ").append(db.isRequireX509()).append("\n");
        sb.append("ssl-san = \"").append(escapeTomlBasicString(db.getSslSan())).append("\"\n");
        sb.append("ssl-ca = \"").append(escapeTomlBasicString(db.getSslCa())).append("\"\n");
        sb.append("ssl-cert = \"").append(escapeTomlBasicString(db.getSslCert())).append("\"\n");
        sb.append("ssl-key = \"").append(escapeTomlBasicString(db.getSslKey())).append("\"\n");
        return sb.toString();
    }

    public static String formatDatabaseArchiveToml(String name, DatabaseConfig db) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Password omitted for security\n");
        sb.append("[database.").append(name).append("]\n");
        sb.append("engine = \"").append(escapeTomlBasicString(db.getEngine())).append("\"\n");
        sb.append("ip = \"").append(escapeTomlBasicString(db.getIp())).append("\"\n");
        sb.append("port = ").append(db.getPort()).append("\n");
        sb.append("username = \"").append(escapeTomlBasicString(db.getUsername())).append("\"\n");
        sb.append("password = \"\"\n");
        sb.append("auto-start = ").append(db.isAutoStart()).append("\n");
        sb.append("auto-backup = ").append(db.isAutoBackup()).append("\n");
        sb.append("backup-interval = ").append(db.getBackupInterval()).append("\n");
        sb.append("max-local-backups = ").append(db.getMaxLocalBackups()).append("\n");
        sb.append("allowed-hosts = \"").append(escapeTomlBasicString(db.getAllowedHosts())).append("\"\n");
        sb.append("ssl = ").append(db.isSsl()).append("\n");
        sb.append("tls-version = \"").append(escapeTomlBasicString(db.getTlsVersion())).append("\"\n");
        sb.append("require-secure-transport = ").append(db.isRequireSecureTransport()).append("\n");
        sb.append("require-x509 = ").append(db.isRequireX509()).append("\n");
        sb.append("ssl-san = \"").append(escapeTomlBasicString(db.getSslSan())).append("\"\n");
        sb.append("ssl-ca = \"\"\n");
        sb.append("ssl-cert = \"\"\n");
        sb.append("ssl-key = \"\"\n");
        return sb.toString();
    }

    private static String escapeTomlBasicString(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            appendEscapedTomlChar(sb, value.charAt(i));
        }
        return sb.toString();
    }

    private static void appendEscapedTomlChars(StringBuilder sb, char[] chars) {
        if (chars == null) {
            return;
        }
        for (char c : chars) {
            appendEscapedTomlChar(sb, c);
        }
    }

    private static void appendEscapedTomlChar(StringBuilder sb, char c) {
        switch (c) {
            case '\\' -> sb.append("\\\\");
            case '"' -> sb.append("\\\"");
            case '\b' -> sb.append("\\b");
            case '\t' -> sb.append("\\t");
            case '\n' -> sb.append("\\n");
            case '\f' -> sb.append("\\f");
            case '\r' -> sb.append("\\r");
            default -> {
                if (c < 0x20 || c == 0x7F) {
                    sb.append(String.format("\\u%04X", (int) c));
                } else {
                    sb.append(c);
                }
            }
        }
    }

    public static String replaceDatabaseSectionInToml(String tomlText, String targetDbName,
            String replacementSection) {
        String normalized = tomlText.replace("\r\n", "\n").replace("\r", "\n");
        String replacement = replacementSection.replace("\r\n", "\n").replace("\r", "\n")
                .replaceAll("[ \\t\\n]+$", "");
        String[] replLines = replacement.isEmpty() ? new String[0] : replacement.split("\n", -1);
        String[] lines = normalized.split("\n", -1);
        List<String> out = new ArrayList<>(lines.length + replLines.length);
        boolean skipping = false;
        boolean replaced = false;
        int multilineState = 0;

        for (int idx = 0; idx < lines.length; idx++) {
            if (idx == lines.length - 1 && lines[idx].isEmpty()) {
                continue;
            }
            String line = lines[idx];
            if (multilineState == 0) {
                String headerContent = extractTomlTableHeader(line);
                if (headerContent != null) {
                    boolean targetHeader = isTargetDatabaseHeader(headerContent, targetDbName);
                    if (targetHeader) {
                        if (!replaced) {
                            for (String rl : replLines) {
                                out.add(rl);
                            }
                            replaced = true;
                        }
                        skipping = true;
                        continue;
                    } else if (skipping) {
                        if (!out.isEmpty() && !out.get(out.size() - 1).trim().isEmpty()) {
                            out.add("");
                        }
                        skipping = false;
                    }
                }
            }
            multilineState = updateMultilineStringState(line, multilineState);
            if (!skipping) {
                out.add(line);
            }
        }

        if (!replaced && replLines.length > 0) {
            while (!out.isEmpty() && out.get(out.size() - 1).trim().isEmpty()) {
                out.remove(out.size() - 1);
            }
            if (!out.isEmpty()) {
                out.add("");
            }
            for (String rl : replLines) {
                out.add(rl);
            }
        }

        while (!out.isEmpty() && out.get(out.size() - 1).trim().isEmpty()) {
            out.remove(out.size() - 1);
        }
        return out.isEmpty() ? "" : (String.join("\n", out) + "\n");
    }

    public static String removeDatabaseSectionFromToml(String tomlText, String targetDbName) {
        String normalized = tomlText.replace("\r\n", "\n").replace("\r", "\n");
        String[] lines = normalized.split("\n", -1);
        List<String> kept = new ArrayList<>(lines.length);
        boolean skipping = false;
        boolean sawSkipped = false;
        int multilineState = 0; // 0 = none, 1 = """, 2 = '''

        for (int idx = 0; idx < lines.length; idx++) {
            // Preserve final trailing empty element from split("\n", -1) only at the end
            if (idx == lines.length - 1 && lines[idx].isEmpty()) {
                continue;
            }
            String line = lines[idx];
            if (multilineState == 0) {
                String headerContent = extractTomlTableHeader(line);
                if (headerContent != null) {
                    boolean targetHeader = isTargetDatabaseHeader(headerContent, targetDbName);
                    if (targetHeader) {
                        skipping = true;
                        sawSkipped = true;
                        while (!kept.isEmpty() && kept.get(kept.size() - 1).trim().isEmpty()) {
                            kept.remove(kept.size() - 1);
                        }
                        continue;
                    } else {
                        if (skipping && sawSkipped && !kept.isEmpty()
                                && !kept.get(kept.size() - 1).trim().isEmpty()) {
                            kept.add("");
                        }
                        skipping = false;
                    }
                }
            }

            multilineState = updateMultilineStringState(line, multilineState);
            if (!skipping) {
                kept.add(line);
            }
        }

        while (!kept.isEmpty() && kept.get(kept.size() - 1).trim().isEmpty()) {
            kept.remove(kept.size() - 1);
        }
        return kept.isEmpty() ? "" : (String.join("\n", kept) + "\n");
    }

    private static String extractTomlTableHeader(String line) {
        String trimmed = line.trim();
        if (!trimmed.startsWith("[")) {
            return null;
        }
        boolean isArrayTable = trimmed.startsWith("[[");
        int start = isArrayTable ? 2 : 1;
        boolean inDouble = false;
        boolean inSingle = false;
        boolean escaped = false;

        for (int i = start; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (inDouble) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inDouble = false;
                }
            } else if (inSingle) {
                if (c == '\'') {
                    inSingle = false;
                }
            } else {
                if (c == '"') {
                    inDouble = true;
                } else if (c == '\'') {
                    inSingle = true;
                } else if (c == ']') {
                    int endBracket = i;
                    int after = i + 1;
                    if (isArrayTable) {
                        if (after >= trimmed.length() || trimmed.charAt(after) != ']') {
                            return null;
                        }
                        after++;
                    }
                    String rest = trimmed.substring(after).trim();
                    if (rest.isEmpty() || rest.startsWith("#")) {
                        return trimmed.substring(start, endBracket).trim();
                    }
                    return null;
                }
            }
        }
        return null;
    }

    private static boolean isTargetDatabaseHeader(String headerContent, String targetDbName) {
        List<String> segments = parseTomlDottedKey(headerContent);
        return segments.size() >= 2
                && "database".equals(segments.get(0))
                && targetDbName.equals(segments.get(1));
    }

    private static List<String> parseTomlDottedKey(String key) {
        List<String> parts = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inDouble = false;
        boolean inSingle = false;
        boolean escaped = false;
        boolean hasToken = false;

        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            if (inDouble) {
                if (escaped) {
                    current.append(c);
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inDouble = false;
                } else {
                    current.append(c);
                }
            } else if (inSingle) {
                if (c == '\'') {
                    inSingle = false;
                } else {
                    current.append(c);
                }
            } else {
                if (c == '"') {
                    inDouble = true;
                    hasToken = true;
                } else if (c == '\'') {
                    inSingle = true;
                    hasToken = true;
                } else if (c == '.') {
                    parts.add(current.toString().trim());
                    current.setLength(0);
                    hasToken = false;
                } else if (!Character.isWhitespace(c)) {
                    current.append(c);
                    hasToken = true;
                }
            }
        }
        if (hasToken || !parts.isEmpty()) {
            parts.add(current.toString().trim());
        }
        return parts;
    }

    private static int updateMultilineStringState(String line, int state) {
        int i = 0;
        int len = line.length();
        boolean inBasic = false;
        boolean inLiteral = false;
        while (i < len) {
            char c = line.charAt(i);
            if (state == 1) {
                if (c == '\\') {
                    i += 2;
                    continue;
                }
                if (i + 2 < len && line.startsWith("\"\"\"", i)) {
                    state = 0;
                    i += 3;
                    continue;
                }
                i++;
            } else if (state == 2) {
                if (i + 2 < len && line.startsWith("'''", i)) {
                    state = 0;
                    i += 3;
                    continue;
                }
                i++;
            } else if (inBasic) {
                if (c == '\\') {
                    i += 2;
                    continue;
                }
                if (c == '"') {
                    inBasic = false;
                }
                i++;
            } else if (inLiteral) {
                if (c == '\'') {
                    inLiteral = false;
                }
                i++;
            } else {
                if (c == '#') {
                    break;
                }
                if (i + 2 < len && line.startsWith("\"\"\"", i)) {
                    state = 1;
                    i += 3;
                    continue;
                }
                if (i + 2 < len && line.startsWith("'''", i)) {
                    state = 2;
                    i += 3;
                    continue;
                }
                if (c == '"') {
                    inBasic = true;
                } else if (c == '\'') {
                    inLiteral = true;
                }
                i++;
            }
        }
        return state;
    }

    private void writeConfigAtomically(Path configPath, String content) throws IOException {
        Path parent = configPath.toAbsolutePath().getParent();
        if (parent == null) {
            parent = Path.of(".").toAbsolutePath();
        }
        Path tempFile;
        if (parent.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Set<PosixFilePermission> perms = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE);
            tempFile = Files.createTempFile(parent, "config_tmp_", ".toml",
                    PosixFilePermissions.asFileAttribute(perms));
        } else {
            tempFile = Files.createTempFile(parent, "config_tmp_", ".toml");
            SecurityUtils.secureFile(tempFile);
        }
        try {
            byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
            try (FileChannel fc = FileChannel.open(tempFile, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    fc.write(buf);
                }
                fc.force(true);
            }

            IOException lastEx = null;
            for (int attempt = 0; attempt < 5; attempt++) {
                try {
                    try {
                        Files.move(tempFile, configPath, StandardCopyOption.REPLACE_EXISTING,
                                StandardCopyOption.ATOMIC_MOVE);
                    } catch (AtomicMoveNotSupportedException e) {
                        Files.move(tempFile, configPath, StandardCopyOption.REPLACE_EXISTING);
                    }
                    SecurityUtils.secureFile(configPath);
                    return;
                } catch (IOException e) {
                    lastEx = e;
                    try {
                        Thread.sleep(200L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new IOException("Interrupted while updating configuration file", ie);
                    }
                }
            }
            throw lastEx != null ? lastEx
                    : new IOException("Failed to replace configuration file (it may be locked by another program).");
        } finally {
            Files.deleteIfExists(tempFile);
        }
    }

    private void createDefaultConfig(File configFile) {
        String defaultToml = "time-zone = \"local\"\n" +
                "log-level = \"warn\"\n" +
                "logs = true\n" +
                "backup-type = \"local\"\n" +
                "password = \"\"\n\n" +
                "[server]\n" +
                "ip = \"\"\n" +
                "port = 22\n" +
                "username = \"\"\n" +
                "password = \"\"\n" +
                "remote-folder = \"/backups\"\n\n" +
                "[google-drive]\n" +
                "rclone-path = \"rclone\"\n" +
                "drive-token = \"\"\n" +
                "client-id = \"\"\n" +
                "client-secret = \"\"\n" +
                "drive-folder = \"DBC_Backups/\"\n\n" +
                "[database.example]\n" +
                "engine = \"mariadb\"\n" +
                "ip = \"127.0.0.1\"\n" +
                "port = 3306\n" +
                "username = \"root\"\n" +
                "password = \"password\"\n" +
                "auto-start = false\n" +
                "auto-backup = false\n" +
                "backup-interval = 24\n" +
                "max-local-backups = 7\n" +
                "allowed-hosts = \"\"\n" +
                "ssl = false\n" +
                "tls-version = \"TLSv1.3\"\n" +
                "require-secure-transport = true\n" +
                "require-x509 = false\n" +
                "ssl-san = \"\"\n" +
                "ssl-ca = \"\"\n" +
                "ssl-cert = \"\"\n" +
                "ssl-key = \"\"\n";
        try {
            Path path = configFile.toPath();
            if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Set<PosixFilePermission> perms = EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE);
                try (SeekableByteChannel ch = Files.newByteChannel(path,
                        EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                        PosixFilePermissions.asFileAttribute(perms));
                        Writer w = Channels.newWriter(ch, StandardCharsets.UTF_8)) {
                    w.write(defaultToml);
                }
            } else {
                Files.writeString(path, defaultToml, StandardCharsets.UTF_8);
                SecurityUtils.secureFile(path);
            }
            System.out.println("Generated default configuration file: " + CONFIG_FILE_NAME);
        } catch (Exception e) {
            System.err.println("Failed to generate default configuration: " + e.getMessage());
        }
    }

    public AppConfig getConfig() {
        return currentConfig;
    }
}
