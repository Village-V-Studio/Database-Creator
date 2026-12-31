package com.villagev.studio.dbc.config;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Locale;

public class DatabaseConfig {
    public static final List<String> SUPPORTED_ENGINES = List.of("mariadb", "postgresql", "redis", "valkey");

    @JsonAlias("type")
    private String engine = "mariadb";
    private String ip = "127.0.0.1";
    private int port = 3306;
    private boolean portExplicitlySet = false;
    private String username = "root";
    private boolean usernameExplicitlySet = false;
    private char[] password = "password".toCharArray();

    @JsonProperty("auto-start")
    private boolean autoStart = false;

    @JsonProperty("auto-backup")
    private boolean autoBackup = false;

    @JsonProperty("backup-interval")
    private int backupInterval = 24;

    @JsonProperty("max-local-backups")
    private int maxLocalBackups = 7;

    @JsonProperty("allowed-hosts")
    private String allowedHosts = "";

    private boolean ssl = false;

    @JsonProperty("tls-version")
    private String tlsVersion = "TLSv1.3";

    @JsonProperty("require-secure-transport")
    private boolean requireSecureTransport = true;

    @JsonProperty("require-x509")
    private boolean requireX509 = false;

    @JsonProperty("ssl-san")
    private String sslSan = "";

    @JsonProperty("ssl-ca")
    private String sslCa = "";

    @JsonProperty("ssl-cert")
    private String sslCert = "";

    @JsonProperty("ssl-key")
    private String sslKey = "";

    public static String normalizeEngine(String raw) {
        if (raw == null || raw.isBlank()) {
            return "mariadb";
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if ("mysql".equals(norm)) {
            return "mariadb";
        }
        if ("postgres".equals(norm) || "pgsql".equals(norm)) {
            return "postgresql";
        }
        if (SUPPORTED_ENGINES.contains(norm)) {
            return norm;
        }
        throw new IllegalArgumentException("Unsupported database engine '" + raw
                + "'. Supported: " + String.join(", ", SUPPORTED_ENGINES));
    }

    public String getEngine() {
        return normalizeEngine(engine);
    }

    public void setEngine(String engine) {
        this.engine = normalizeEngine(engine);
    }

    public boolean isRedisFamily() {
        String norm = getEngine();
        return "redis".equals(norm) || "valkey".equals(norm);
    }

    public boolean isPostgres() {
        return "postgresql".equals(getEngine());
    }

    public boolean isMariaDb() {
        return "mariadb".equals(getEngine());
    }

    public String displayEngine() {
        return switch (getEngine()) {
            case "redis" -> "Redis";
            case "valkey" -> "Valkey";
            case "postgresql" -> "PostgreSQL";
            default -> "MariaDB";
        };
    }

    public String getIp() {
        return ip;
    }

    public void setIp(String ip) {
        this.ip = ip != null && !ip.isBlank() ? ip.trim() : "127.0.0.1";
    }

    public int getPort() {
        if (portExplicitlySet && port > 0 && port <= 65535) {
            return port;
        }
        if (isRedisFamily()) {
            return 6379;
        }
        return isPostgres() ? 5432 : 3306;
    }

    public void setPort(int port) {
        if (port > 0 && port <= 65535) {
            this.port = port;
            this.portExplicitlySet = true;
        } else {
            this.portExplicitlySet = false;
            this.port = isRedisFamily() ? 6379 : (isPostgres() ? 5432 : 3306);
        }
    }

    public String getUsername() {
        if (usernameExplicitlySet && username != null && !username.isBlank()) {
            return username;
        }
        if (isRedisFamily()) {
            return "default";
        }
        return isPostgres() ? "postgres" : "root";
    }

    public void setUsername(String username) {
        if (username != null && !username.isBlank()) {
            this.username = username.trim();
            this.usernameExplicitlySet = true;
        } else {
            this.usernameExplicitlySet = false;
            this.username = isRedisFamily() ? "default" : (isPostgres() ? "postgres" : "root");
        }
    }

    public char[] getPassword() {
        return password;
    }

    public void setPassword(char[] password) {
        this.password = password != null ? password : new char[0];
    }

    public boolean isAutoStart() {
        return autoStart;
    }

    public void setAutoStart(boolean autoStart) {
        this.autoStart = autoStart;
    }

    public boolean isAutoBackup() {
        return autoBackup;
    }

    public void setAutoBackup(boolean autoBackup) {
        this.autoBackup = autoBackup;
    }

    public int getBackupInterval() {
        return Math.max(1, backupInterval);
    }

    public void setBackupInterval(int backupInterval) {
        this.backupInterval = Math.max(1, backupInterval);
    }

    public int getMaxLocalBackups() {
        return maxLocalBackups;
    }

    public void setMaxLocalBackups(int maxLocalBackups) {
        this.maxLocalBackups = maxLocalBackups;
    }

    public String getAllowedHosts() {
        return allowedHosts != null ? allowedHosts : "";
    }

    public void setAllowedHosts(String allowedHosts) {
        this.allowedHosts = allowedHosts != null ? allowedHosts.trim() : "";
    }

    public boolean isSsl() {
        return ssl;
    }

    public void setSsl(boolean ssl) {
        this.ssl = ssl;
    }

    public String getTlsVersion() {
        return (tlsVersion != null && !tlsVersion.isBlank()) ? tlsVersion.trim() : "TLSv1.3";
    }

    public void setTlsVersion(String tlsVersion) {
        this.tlsVersion = (tlsVersion != null && !tlsVersion.isBlank()) ? tlsVersion.trim() : "TLSv1.3";
    }

    public boolean isRequireSecureTransport() {
        return requireSecureTransport;
    }

    public void setRequireSecureTransport(boolean requireSecureTransport) {
        this.requireSecureTransport = requireSecureTransport;
    }

    public boolean isRequireX509() {
        return requireX509;
    }

    public void setRequireX509(boolean requireX509) {
        this.requireX509 = requireX509;
    }

    public String getSslSan() {
        return sslSan != null ? sslSan : "";
    }

    public void setSslSan(String sslSan) {
        this.sslSan = sslSan != null ? sslSan.trim() : "";
    }

    public String getSslCa() {
        return sslCa != null ? sslCa : "";
    }

    public void setSslCa(String sslCa) {
        this.sslCa = sslCa != null ? sslCa.trim() : "";
    }

    public String getSslCert() {
        return sslCert != null ? sslCert : "";
    }

    public void setSslCert(String sslCert) {
        this.sslCert = sslCert != null ? sslCert.trim() : "";
    }

    public String getSslKey() {
        return sslKey != null ? sslKey : "";
    }

    public void setSslKey(String sslKey) {
        this.sslKey = sslKey != null ? sslKey.trim() : "";
    }

    public DatabaseConfig copy() {
        DatabaseConfig c = new DatabaseConfig();
        c.engine = this.engine;
        c.ip = this.ip;
        c.port = this.port;
        c.portExplicitlySet = this.portExplicitlySet;
        c.username = this.username;
        c.usernameExplicitlySet = this.usernameExplicitlySet;
        c.password = this.password != null ? this.password.clone() : new char[0];
        c.autoStart = this.autoStart;
        c.autoBackup = this.autoBackup;
        c.backupInterval = this.backupInterval;
        c.maxLocalBackups = this.maxLocalBackups;
        c.allowedHosts = this.allowedHosts;
        c.ssl = this.ssl;
        c.tlsVersion = this.tlsVersion;
        c.requireSecureTransport = this.requireSecureTransport;
        c.requireX509 = this.requireX509;
        c.sslSan = this.sslSan;
        c.sslCa = this.sslCa;
        c.sslCert = this.sslCert;
        c.sslKey = this.sslKey;
        return c;
    }
}
