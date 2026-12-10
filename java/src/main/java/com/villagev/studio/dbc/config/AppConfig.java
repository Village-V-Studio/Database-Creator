package com.villagev.studio.dbc.config;

import java.util.LinkedHashMap;
import java.util.Map;
import com.fasterxml.jackson.annotation.JsonProperty;

public class AppConfig {
    @JsonProperty("time-zone")
    private String timeZone = "local";

    @JsonProperty("log-level")
    private String logLevel = "warn";

    @JsonProperty("logs")
    private boolean logs = true;

    @JsonProperty("backup-type")
    private String backupType = "local";

    @JsonProperty("password")
    private char[] password = new char[0];

    @JsonProperty("google-drive")
    private GoogleDrive googleDrive = new GoogleDrive();

    @JsonProperty("server")
    private ServerConfig server = new ServerConfig();

    @JsonProperty("database")
    private Map<String, DatabaseConfig> databases = new LinkedHashMap<>();

    public String getTimeZone() {
        return timeZone;
    }

    public void setTimeZone(String timeZone) {
        this.timeZone = timeZone != null && !timeZone.isBlank() ? timeZone.trim() : "local";
    }

    public String getLogLevel() {
        return logLevel;
    }

    public void setLogLevel(String logLevel) {
        this.logLevel = logLevel != null && !logLevel.isBlank() ? logLevel.trim() : "warn";
    }

    public boolean isLogs() {
        return logs;
    }

    public void setLogs(boolean logs) {
        this.logs = logs;
    }

    public String getBackupType() {
        return backupType;
    }

    public void setBackupType(String backupType) {
        this.backupType = backupType != null && !backupType.isBlank() ? backupType.trim() : "local";
    }

    public char[] getPassword() {
        return password;
    }

    public void setPassword(char[] password) {
        this.password = password != null ? password : new char[0];
    }

    public GoogleDrive getGoogleDrive() {
        return googleDrive;
    }

    public void setGoogleDrive(GoogleDrive googleDrive) {
        this.googleDrive = googleDrive != null ? googleDrive : new GoogleDrive();
    }

    public ServerConfig getServer() {
        return server;
    }

    public void setServer(ServerConfig server) {
        this.server = server != null ? server : new ServerConfig();
    }

    public Map<String, DatabaseConfig> getDatabases() {
        return databases;
    }

    public void setDatabases(Map<String, DatabaseConfig> databases) {
        this.databases = databases != null ? new LinkedHashMap<>(databases) : new LinkedHashMap<>();
    }
}
