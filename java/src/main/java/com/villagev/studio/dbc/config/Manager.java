package com.villagev.studio.dbc.config;

import java.io.File;
import java.io.Writer;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.Set;
import com.villagev.studio.dbc.core.SecurityUtils;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.dataformat.toml.TomlMapper;

public class Manager {
    private static final String CONFIG_FILE_NAME = "config.toml";
    private final ObjectMapper tomlMapper;
    private volatile AppConfig currentConfig;

    public Manager() {
        this.tomlMapper = TomlMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
    }

    public boolean loadConfig() {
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
                "ip = \"127.0.0.1\"\n" +
                "port = 3306\n" +
                "username = \"root\"\n" +
                "password = \"password\"\n" +
                "auto-start = false\n" +
                "auto-backup = false\n" +
                "backup-interval = 24\n" +
                "max-local-backups = 7\n";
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
