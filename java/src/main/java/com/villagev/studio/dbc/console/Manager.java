package com.villagev.studio.dbc.console;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.jline.reader.Candidate;
import org.jline.reader.Completer;
import org.jline.reader.EndOfFileException;
import org.jline.reader.LineReader;
import org.jline.reader.LineReaderBuilder;
import org.jline.reader.UserInterruptException;
import org.jline.terminal.Terminal;
import org.jline.terminal.TerminalBuilder;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;
import com.villagev.studio.dbc.core.BackupManager;
import com.villagev.studio.dbc.core.DatabaseManager;
import com.villagev.studio.dbc.core.LogManager;
import com.villagev.studio.dbc.core.TlsManager;
import com.villagev.studio.dbc.core.TrashManager;

public class Manager {
    public interface PromptIO {
        String readLine(String prompt);

        String readPassword(String prompt);
    }

    private final com.villagev.studio.dbc.config.Manager configManager;
    private final DatabaseManager dbManager;
    private final BackupManager backupManager;
    private final TrashManager trashManager;
    private final ExecutorService manualBackupExecutor;
    private String pendingCommand = null;
    private Instant pendingCommandTime = null;

    public Manager(com.villagev.studio.dbc.config.Manager configManager, DatabaseManager dbManager,
            BackupManager backupManager) {
        this(configManager, dbManager, backupManager, new TrashManager());
    }

    public Manager(com.villagev.studio.dbc.config.Manager configManager, DatabaseManager dbManager,
            BackupManager backupManager, TrashManager trashManager) {
        this.configManager = configManager;
        this.dbManager = dbManager;
        this.backupManager = backupManager;
        this.trashManager = trashManager != null ? trashManager : new TrashManager();
        this.manualBackupExecutor = new ThreadPoolExecutor(1, 1,
                0L, TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<>(64),
                new ThreadPoolExecutor.AbortPolicy());
    }

    public void start() {
        try (Terminal terminal = TerminalBuilder.builder().system(true).build()) {
            LineReader lineReader = LineReaderBuilder.builder()
                    .terminal(terminal)
                    .completer(createCompleter())
                    .build();
            PromptIO terminalPrompt = new PromptIO() {
                private LineReader createWizardReader() {
                    org.jline.reader.impl.DefaultParser rawParser = new org.jline.reader.impl.DefaultParser();
                    rawParser.setEscapeChars(new char[0]);
                    rawParser.setEofOnUnclosedQuote(false);
                    rawParser.setEofOnEscapedNewLine(false);
                    return LineReaderBuilder.builder()
                            .terminal(terminal)
                            .parser(rawParser)
                            .option(LineReader.Option.DISABLE_EVENT_EXPANSION, true)
                            .build();
                }

                @Override
                public String readLine(String prompt) {
                    LineReader wizardReader = createWizardReader();
                    LogManager.setLineReader(wizardReader);
                    try {
                        return wizardReader.readLine(prompt);
                    } finally {
                        LogManager.setLineReader(lineReader);
                    }
                }

                @Override
                public String readPassword(String prompt) {
                    boolean isDumb = Terminal.TYPE_DUMB.equals(terminal.getType())
                            || Terminal.TYPE_DUMB_COLOR.equals(terminal.getType());
                    LineReader wizardReader = createWizardReader();
                    LogManager.setLineReader(wizardReader);
                    try {
                        return isDumb ? wizardReader.readLine(prompt) : wizardReader.readLine(prompt, '*');
                    } finally {
                        LogManager.setLineReader(lineReader);
                    }
                }
            };
            LogManager.setLineReader(lineReader);
            System.out.println("Type 'help' for a list of commands.");
            try {
                while (true) {
                    String line;
                    try {
                        line = lineReader.readLine("> ").trim();
                    } catch (UserInterruptException e) {
                        continue;
                    } catch (EndOfFileException e) {
                        System.out.println("\nShutting down Database Creator safely...");
                        break;
                    }
                    if (line.isEmpty())
                        continue;
                    LogManager.logCommand(line);
                    boolean keepRunning = true;
                    try {
                        keepRunning = processCommand(line, terminalPrompt);
                    } catch (Exception cmdEx) {
                        System.err.println("[ERROR] Command execution failed: " + cmdEx.getMessage());
                    }
                    if (!keepRunning) {
                        break;
                    }
                }
            } finally {
                LogManager.setLineReader(null);
                manualBackupExecutor.shutdown();
                try {
                    if (!manualBackupExecutor.awaitTermination(30, TimeUnit.SECONDS)) {
                        manualBackupExecutor.shutdownNow();
                    }
                } catch (InterruptedException e) {
                    manualBackupExecutor.shutdownNow();
                    Thread.currentThread().interrupt();
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    boolean processCommand(String line, PromptIO promptIO) {
        if (line.equalsIgnoreCase("exit") || line.equalsIgnoreCase("quit")) {
            System.out.println("Shutting down Database Creator safely...");
            return false;
        }
        Instant now = Instant.now();
        if (pendingCommand != null && pendingCommandTime != null && !now.minusSeconds(5).isBefore(pendingCommandTime)) {
            pendingCommand = null;
            pendingCommandTime = null;
        }

        if (line.equalsIgnoreCase("stop")) {
            if ("stop".equals(pendingCommand)) {
                pendingCommand = null;
                pendingCommandTime = null;
                System.out.println("Shutting down Database Creator safely...");
                return false;
            }
            if (pendingCommand != null) {
                System.out.println("Confirmation cancelled.");
            }
            pendingCommand = "stop";
            pendingCommandTime = now;
            System.out.println("Are you sure? Type 'stop' again within 5 seconds to confirm.");
            return true;
        }

        String[] args = line.split("\\s+");
        String action = args[0].toLowerCase(Locale.ROOT);
        String targets = null;
        if (args.length > 1) {
            targets = String.join(",", Arrays.copyOfRange(args, 1, args.length));
        }

        if (pendingCommand != null && !(action.equals("backup") && targets == null && "backup".equals(pendingCommand))) {
            pendingCommand = null;
            pendingCommandTime = null;
            System.out.println("Confirmation cancelled.");
        }

        if (line.equalsIgnoreCase("help") || line.equalsIgnoreCase("?")) {
            System.out.println("Commands:");
            System.out.println("  create [name] [-e <engine>] - Create a new database interactively (mariadb/postgresql/redis/valkey)");
            System.out.println("  delete <name> [-f]    - Delete a database (7-day trash or permanent with -f)");
            System.out.println("  tls <name|all> <cmd>  - Manage TLS/mTLS (cmd: status, init, rotate)");
            System.out.println("  enable [name1,name2]  - Start databases");
            System.out.println("  disable [name1,name2] - Stop databases");
            System.out.println("  reload [name1,name2]  - Reload config (and restart DBs)");
            System.out.println("  backup [name1,name2]  - Run manual backup (double tap for all)");
            System.out.println("  status                - Show all databases state");
            System.out.println("  stop                  - Safely shutdown manager (double tap)");
            System.out.println("  help                  - Show this help menu");
            return true;
        }

        AppConfig config = configManager.getConfig();
        if (action.equals("backup") && targets == null) {
            if ("backup".equals(pendingCommand)) {
                pendingCommand = null;
                pendingCommandTime = null;
                try {
                    manualBackupExecutor.submit(() -> backupManager.backupAllActive(config, true));
                    System.out.println("Global backup process started in background...");
                } catch (RejectedExecutionException e) {
                    System.out.println("Backup queue is full. Please wait for current backups to finish.");
                }
                return true;
            }
            pendingCommand = "backup";
            pendingCommandTime = now;
            System.out.println("Are you sure? Type '" + line + "' again within 5 seconds to confirm.");
            return true;
        }

        switch (action) {
            case "create":
                handleCreateCommand(args, promptIO);
                break;
            case "delete":
                handleDeleteCommand(args, promptIO);
                break;
            case "tls":
                handleTlsCommand(args);
                break;
            case "enable":
                for (String name : resolveDbNames(targets, config)) {
                    dbManager.startDatabase(name, config.getDatabases().get(name));
                }
                break;
            case "disable":
                for (String name : resolveDbNames(targets, config)) {
                    dbManager.stopDatabase(name);
                }
                break;
            case "backup":
                if (targets != null) {
                    List<String> names = resolveDbNames(targets, config);
                    if (!names.isEmpty()) {
                        Map<String, DatabaseConfig> snapshot = new LinkedHashMap<>();
                        for (String name : names) {
                            DatabaseConfig dc = config.getDatabases().get(name);
                            if (dc != null) {
                                snapshot.put(name, dc);
                            }
                        }
                        if (!snapshot.isEmpty()) {
                            try {
                                manualBackupExecutor.submit(() -> {
                                    for (Map.Entry<String, DatabaseConfig> e : snapshot.entrySet()) {
                                        backupManager.runBackup(e.getKey(), e.getValue(), config, true);
                                    }
                                });
                                System.out.println("Backup process started in background...");
                            } catch (RejectedExecutionException e) {
                                System.out.println("Backup queue is full. Please wait for current backups to finish.");
                            }
                        }
                    }
                }
                break;
            case "reload":
                System.out.println("Reloading configuration...");
                Map<String, DatabaseConfig> oldDbs = new LinkedHashMap<>(config.getDatabases());
                if (targets != null) {
                    com.villagev.studio.dbc.config.Manager.TargetedReloadResult reloadRes =
                            configManager.reloadForTargets(targets);
                    if (reloadRes == null) {
                        break;
                    }
                    AppConfig newConfig = reloadRes.config();
                    try {
                        LogManager.applyTimeZone(newConfig.getTimeZone());
                    } catch (Exception e) {
                        System.out.println("[WARNING] Invalid time-zone in config.toml: '" + newConfig.getTimeZone()
                                + "' — keeping previous timezone.");
                    }
                    LogManager.updateConfig(newConfig.isLogs(), newConfig.getLogLevel());
                    LogManager.debug("Log level updated to: " + newConfig.getLogLevel().toUpperCase(Locale.ROOT));
                    for (String name : reloadRes.resolvedNames()) {
                        boolean wasRunning = dbManager.isRunning(name);
                        if (!newConfig.getDatabases().containsKey(name)) {
                            System.out.println("Database " + name + " was removed from config. Stopping it.");
                            if (wasRunning) {
                                dbManager.stopDatabase(name);
                            }
                        } else {
                            DatabaseConfig newDbConfig = newConfig.getDatabases().get(name);
                            if (wasRunning) {
                                DatabaseConfig baseline = dbManager.getActiveConfig(name);
                                if (baseline == null) {
                                    baseline = oldDbs.get(name);
                                }
                                boolean tlsFilesChanged = dbManager.hasActiveTlsFilesChanged(name);
                                if (baseline == null || isDbConfigChanged(baseline, newDbConfig) || tlsFilesChanged) {
                                    System.out.println("Reloading database: " + name
                                            + (tlsFilesChanged ? " (TLS certificates changed)..." : " (config changed)..."));
                                    dbManager.stopDatabase(name);
                                    dbManager.startDatabase(name, newDbConfig);
                                } else {
                                    System.out.println("Database " + name + " config unchanged. Skipping.");
                                }
                            } else {
                                DatabaseConfig oldDbConfig = oldDbs.get(name);
                                boolean shouldAutoStart = newDbConfig.isAutoStart()
                                        && (oldDbConfig == null || !oldDbConfig.isAutoStart());
                                if (shouldAutoStart) {
                                    if (oldDbConfig == null) {
                                        System.out.println("Starting new database: " + name + "...");
                                    } else {
                                        System.out.println("Starting database: " + name + " (auto-start enabled)...");
                                    }
                                    dbManager.startDatabase(name, newDbConfig);
                                } else {
                                    System.out.println("Configuration reloaded for stopped database '" + name + "'.");
                                }
                            }
                        }
                    }
                } else {
                    if (!configManager.loadConfig()) {
                        break;
                    }
                    AppConfig newConfig = configManager.getConfig();
                    try {
                        LogManager.applyTimeZone(newConfig.getTimeZone());
                    } catch (Exception e) {
                        System.out.println("[WARNING] Invalid time-zone in config.toml: '" + newConfig.getTimeZone()
                                + "' — keeping previous timezone.");
                    }
                    LogManager.updateConfig(newConfig.isLogs(), newConfig.getLogLevel());
                    LogManager.debug("Log level updated to: " + newConfig.getLogLevel().toUpperCase(Locale.ROOT));
                    Set<String> removalCandidates = new LinkedHashSet<>(oldDbs.keySet());
                    removalCandidates.addAll(dbManager.getRunningNames());
                    for (String oldName : removalCandidates) {
                        if (!newConfig.getDatabases().containsKey(oldName)) {
                            System.out.println("Database " + oldName + " was removed from config. Stopping it.");
                            if (dbManager.isRunning(oldName)) {
                                dbManager.stopDatabase(oldName);
                            }
                        }
                    }
                    for (Map.Entry<String, DatabaseConfig> entry : newConfig.getDatabases().entrySet()) {
                        String name = entry.getKey();
                        DatabaseConfig newDbConfig = entry.getValue();
                        boolean wasRunning = dbManager.isRunning(name);
                        if (wasRunning) {
                            DatabaseConfig baseline = dbManager.getActiveConfig(name);
                            if (baseline == null) {
                                baseline = oldDbs.get(name);
                            }
                            boolean tlsFilesChanged = dbManager.hasActiveTlsFilesChanged(name);
                            if (baseline == null || isDbConfigChanged(baseline, newDbConfig) || tlsFilesChanged) {
                                System.out.println("Reloading database: " + name
                                        + (tlsFilesChanged ? " (TLS certificates changed)..." : " (config changed)..."));
                                dbManager.stopDatabase(name);
                                dbManager.startDatabase(name, newDbConfig);
                            }
                        } else {
                            DatabaseConfig oldDbConfig = oldDbs.get(name);
                            if (newDbConfig.isAutoStart() && (oldDbConfig == null || !oldDbConfig.isAutoStart())) {
                                if (oldDbConfig == null) {
                                    System.out.println("Starting new database: " + name + "...");
                                } else {
                                    System.out.println("Starting database: " + name + " (auto-start enabled)...");
                                }
                                dbManager.startDatabase(name, newDbConfig);
                            }
                        }
                    }
                }
                break;
            case "status":
                System.out.println("\n----------------------------------------------------------------------------------------");
                System.out.printf("%-20s %-10s %-10s %-8s %-13s %-22s\n",
                        "Name", "Engine", "Status", "Port", "Auto-Backup", "TLS");
                System.out.println("----------------------------------------------------------------------------------------");
                for (Map.Entry<String, DatabaseConfig> entry : config.getDatabases().entrySet()) {
                    String name = entry.getKey();
                    DatabaseConfig dbConfig = entry.getValue();
                    String state = dbManager.isRunning(name) ? "[RUNNING]" : "[STOPPED]";
                    String tlsLabel = formatTlsLabel(dbConfig);
                    System.out.printf("%-20s %-10s %-10s %-8s %-13s %-22s\n",
                            name, dbConfig.displayEngine(), state, dbConfig.getPort(),
                            dbConfig.isAutoBackup(), tlsLabel);
                }
                System.out.println("----------------------------------------------------------------------------------------");
                int trashCount = trashManager.countTrashItems();
                if (trashCount > 0) {
                    System.out.println("Trash: " + trashCount + " deleted database(s) in 'trash/' (auto-deleted after "
                            + TrashManager.RETENTION_DAYS + " days).");
                }
                System.out.println();
                break;
            default:
                System.out.println("Unknown command. Type 'help'.");
        }
        return true;
    }

    private void handleCreateCommand(String[] args, PromptIO promptIO) {
        String cliEngine = null;
        List<String> positional = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            String tok = args[i].trim();
            String lower = tok.toLowerCase(Locale.ROOT);
            if (lower.equals("--engine") || lower.equals("-e")) {
                if (i + 1 >= args.length) {
                    System.out.println("Missing value for --engine. Usage: create [name] [--engine <mariadb|postgresql|redis|valkey>]");
                    return;
                }
                try {
                    cliEngine = DatabaseConfig.normalizeEngine(args[i + 1]);
                } catch (IllegalArgumentException e) {
                    System.out.println(e.getMessage());
                    return;
                }
                i++;
            } else if (lower.startsWith("--engine=")) {
                try {
                    cliEngine = DatabaseConfig.normalizeEngine(tok.substring("--engine=".length()));
                } catch (IllegalArgumentException e) {
                    System.out.println(e.getMessage());
                    return;
                }
            } else if (lower.startsWith("-")) {
                System.out.println("Unknown option '" + tok + "'. Usage: create [name] [--engine <mariadb|postgresql|redis|valkey>]");
                return;
            } else {
                positional.add(tok);
            }
        }
        if (positional.size() > 1) {
            System.out.println("Usage: create [name] [--engine <mariadb|postgresql|redis|valkey>]");
            return;
        }
        AppConfig config = configManager.getConfig();
        AppConfig diskConfig;
        try {
            diskConfig = configManager.peekDiskConfig();
        } catch (Exception e) {
            System.err.println("[ERROR] config.toml currently has syntax errors or cannot be read: " + e.getMessage());
            System.err.println("Please fix or finish saving config.toml before creating a database.");
            return;
        }
        try {
            String name;
            if (positional.size() == 1) {
                name = positional.get(0);
                if (!validateNewDbName(name, config, diskConfig)) {
                    return;
                }
            } else {
                while (true) {
                    name = promptIO.readLine("Database name: ").trim();
                    if (validateNewDbName(name, config, diskConfig)) {
                        break;
                    }
                }
            }

            if (Files.exists(Path.of("databases", name))) {
                System.out.println("Note: Data directory 'databases/" + name
                        + "' already exists on disk and will be reused.");
            }

            String engine;
            if (cliEngine != null) {
                engine = cliEngine;
            } else {
                while (true) {
                    String rawEngine = promptIO
                            .readLine("Database engine (mariadb/postgresql/redis/valkey) [mariadb]: ")
                            .trim().toLowerCase(Locale.ROOT);
                    if (rawEngine.isEmpty() || rawEngine.equals("1")
                            || rawEngine.equals("mariadb") || rawEngine.equals("mysql")) {
                        engine = "mariadb";
                        break;
                    } else if (rawEngine.equals("2") || rawEngine.equals("redis")) {
                        engine = "redis";
                        break;
                    } else if (rawEngine.equals("3") || rawEngine.equals("valkey")) {
                        engine = "valkey";
                        break;
                    } else if (rawEngine.equals("4") || rawEngine.equals("postgresql")
                            || rawEngine.equals("postgres") || rawEngine.equals("pgsql")) {
                        engine = "postgresql";
                        break;
                    }
                    System.out.println("Unsupported engine. Choose mariadb, postgresql, redis, or valkey.");
                }
            }
            boolean isRedis = "redis".equals(engine) || "valkey".equals(engine);
            boolean isPg = "postgresql".equals(engine);

            String ip;
            String normalizedIp;
            while (true) {
                String rawIp = promptIO.readLine("IP address [127.0.0.1]: ").trim();
                ip = rawIp.isEmpty() ? "127.0.0.1" : rawIp;
                normalizedIp = DatabaseManager.normalizeBindAddress(ip);
                if (normalizedIp.matches("^[a-zA-Z0-9.:_-]+$") || normalizedIp.equals("%")) {
                    break;
                }
                System.out.println("Invalid IP address or hostname. Please try again.");
            }

            String allowedHosts = "";
            if (!isRedis && !DatabaseManager.isLoopbackBindAddress(normalizedIp)) {
                while (true) {
                    String rawAllowed = promptIO
                            .readLine("Allowed client hosts (e.g. 10.0.0.1,192.168.1.%, leave empty for '%'): ")
                            .trim();
                    if (rawAllowed.isEmpty()) {
                        allowedHosts = "";
                        break;
                    }
                    try {
                        DatabaseManager.parseAllowedHosts(rawAllowed);
                        allowedHosts = rawAllowed;
                        break;
                    } catch (IllegalArgumentException e) {
                        System.out.println(e.getMessage());
                    }
                }
            }

            int suggestedPort = suggestFreePort(config, diskConfig, engine);
            String connectHost = DatabaseManager.resolveConnectHost(ip);
            int port;
            while (true) {
                String rawPort = promptIO.readLine("Port [" + suggestedPort + "]: ").trim();
                if (rawPort.isEmpty()) {
                    port = suggestedPort;
                } else {
                    try {
                        port = Integer.parseInt(rawPort);
                    } catch (NumberFormatException e) {
                        System.out.println("Invalid port number. Enter a value between 1 and 65535.");
                        continue;
                    }
                }
                if (port < 1 || port > 65535) {
                    System.out.println("Port must be between 1 and 65535.");
                    continue;
                }
                String conflictDb = findDbUsingPort(config, diskConfig, port);
                if (conflictDb != null) {
                    System.out.println("Port " + port + " is already assigned to database '" + conflictDb
                            + "'. Please choose another port.");
                    continue;
                }
                if (DatabaseManager.isPortOpen(connectHost, port, 250)) {
                    String useBusyPort = promptIO
                            .readLine("Port " + port + " is currently in use on " + connectHost
                                    + ". Use it anyway? [y/N]: ")
                            .trim().toLowerCase(Locale.ROOT);
                    if (!useBusyPort.equals("y") && !useBusyPort.equals("yes")) {
                        continue;
                    }
                }
                break;
            }

            String defaultUser = isRedis ? "default" : (isPg ? "postgres" : "root");
            int maxUserLen = isPg ? 63 : 80;
            String userRegex = isRedis ? "^[a-zA-Z0-9_.-]+$" : "^[a-zA-Z0-9_]+$";
            String username;
            while (true) {
                String rawUser = promptIO.readLine("Username [" + defaultUser + "]: ").trim();
                username = rawUser.isEmpty() ? defaultUser : rawUser;
                if (username.length() <= maxUserLen && username.matches(userRegex)) {
                    if (isPg && username.toLowerCase(Locale.ROOT).startsWith("pg_")) {
                        System.out.println("PostgreSQL role names starting with 'pg_' are reserved. Please choose another username.");
                        continue;
                    }
                    break;
                }
                if (isRedis) {
                    System.out.println("Username must be 1-80 alphanumeric characters, '_', '.', or '-'.");
                } else if (isPg) {
                    System.out.println("Username must be 1-63 alphanumeric characters or underscores.");
                } else {
                    System.out.println("Username must be 1-80 alphanumeric characters or underscores.");
                }
            }

            char[] password;
            while (true) {
                String pw1 = promptIO.readPassword("Password: ");
                String pw2 = promptIO.readPassword("Confirm password: ");
                if (!Objects.equals(pw1, pw2)) {
                    System.out.println("Passwords do not match. Please try again.");
                    continue;
                }
                if (pw1.isEmpty()) {
                    String confirmEmpty = promptIO
                            .readLine("Empty password entered. Continue without a password? [y/N]: ").trim()
                            .toLowerCase(Locale.ROOT);
                    if (!confirmEmpty.equals("y") && !confirmEmpty.equals("yes")) {
                        continue;
                    }
                }
                password = pw1.toCharArray();
                break;
            }

            String rawAutoStart = promptIO.readLine("Auto-start on launch? [y/N]: ").trim().toLowerCase(Locale.ROOT);
            boolean autoStart = rawAutoStart.equals("y") || rawAutoStart.equals("yes");

            String rawAutoBackup = promptIO.readLine("Enable auto-backup? [y/N]: ").trim().toLowerCase(Locale.ROOT);
            boolean autoBackup = rawAutoBackup.equals("y") || rawAutoBackup.equals("yes");

            int backupInterval = 24;
            int maxLocalBackups = 7;
            if (autoBackup) {
                while (true) {
                    String rawInt = promptIO.readLine("Backup interval in hours [24]: ").trim();
                    if (rawInt.isEmpty()) {
                        backupInterval = 24;
                        break;
                    }
                    try {
                        int val = Integer.parseInt(rawInt);
                        if (val >= 1) {
                            backupInterval = val;
                            break;
                        }
                    } catch (NumberFormatException ignored) {
                    }
                    System.out.println("Please enter an integer >= 1.");
                }
                while (true) {
                    String rawMax = promptIO.readLine("Max local backups (0 = unlimited) [7]: ").trim();
                    if (rawMax.isEmpty()) {
                        maxLocalBackups = 7;
                        break;
                    }
                    try {
                        int val = Integer.parseInt(rawMax);
                        if (val >= 0) {
                            maxLocalBackups = val;
                            break;
                        }
                    } catch (NumberFormatException ignored) {
                    }
                    System.out.println("Please enter an integer >= 0.");
                }
            }

            String rawSsl = promptIO.readLine("Enable TLS 1.3 encryption? (y/N): ").trim().toLowerCase(Locale.ROOT);
            boolean sslEnabled = rawSsl.equals("y") || rawSsl.equals("yes");
            boolean requireX509 = false;
            String sslSan = "";
            if (sslEnabled) {
                String mtlsPrompt = isRedis
                        ? "Require client certificate / mTLS (tls-auth-clients yes)? (y/N): "
                        : (isPg
                                ? "Require client certificate / mTLS (clientcert=verify-ca)? (y/N): "
                                : "Require client certificate / mTLS (REQUIRE X509)? (y/N): ");
                String rawMtls = promptIO.readLine(mtlsPrompt).trim().toLowerCase(Locale.ROOT);
                requireX509 = rawMtls.equals("y") || rawMtls.equals("yes");
                if (!isRedis && !isPg && requireX509 && username.equalsIgnoreCase("root")) {
                    System.out.println("[WARNING] require-x509 with username 'root' keeps local root usable without X509 "
                            + "for internal operations. Consider using a dedicated non-root username for strict mTLS.");
                }
                while (true) {
                    String rawSan = promptIO
                            .readLine("Extra SANs for remote access (e.g. IP:1.2.3.4,DNS:db.example.com, leave empty for local): ")
                            .trim();
                    if (rawSan.isEmpty()) {
                        sslSan = "";
                        break;
                    }
                    try {
                        TlsManager.buildServerSans(ip, rawSan);
                        sslSan = rawSan;
                        break;
                    } catch (IllegalArgumentException e) {
                        System.out.println("Invalid SAN entry: " + e.getMessage());
                    }
                }
            }

            DatabaseConfig newDb = new DatabaseConfig();
            newDb.setEngine(engine);
            newDb.setIp(ip);
            newDb.setPort(port);
            newDb.setUsername(username);
            newDb.setPassword(password);
            newDb.setAutoStart(autoStart);
            newDb.setAutoBackup(autoBackup);
            newDb.setBackupInterval(backupInterval);
            newDb.setMaxLocalBackups(maxLocalBackups);
            newDb.setAllowedHosts(allowedHosts);
            newDb.setSsl(sslEnabled);
            newDb.setTlsVersion("TLSv1.3");
            newDb.setRequireSecureTransport(true);
            newDb.setRequireX509(requireX509);
            newDb.setSslSan(sslSan);

            TlsManager.TlsBundle generatedTls = null;
            if (sslEnabled) {
                try {
                    generatedTls = dbManager.getTlsManager().ensureDatabaseTls(name, newDb);
                } catch (Exception e) {
                    System.err.println("[ERROR] Failed to generate TLS certificates: " + e.getMessage());
                    String fallback = promptIO
                            .readLine("Continue creating database with TLS disabled? [y/N]: ")
                            .trim().toLowerCase(Locale.ROOT);
                    if (!fallback.equals("y") && !fallback.equals("yes")) {
                        return;
                    }
                    newDb.setSsl(false);
                    newDb.setRequireX509(false);
                    newDb.setSslSan("");
                }
            }

            if (!configManager.addDatabase(name, newDb)) {
                return;
            }

            System.out.println("Database '" + name + "' successfully added to config.toml! (Engine: "
                    + newDb.displayEngine() + ", IP: " + ip + ", Port: "
                    + port + ", User: " + username + ", TLS: " + formatTlsLabel(newDb) + ")");
            if (generatedTls != null && !generatedTls.customCerts()) {
                printClientCertPaths(generatedTls);
            }
            String startNow = promptIO.readLine("Start database '" + name + "' now? [Y/n]: ").trim()
                    .toLowerCase(Locale.ROOT);
            if (startNow.isEmpty() || startNow.equals("y") || startNow.equals("yes")) {
                DatabaseConfig loaded = configManager.getConfig().getDatabases().get(name);
                dbManager.startDatabase(name, loaded != null ? loaded : newDb);
            }
        } catch (UserInterruptException | EndOfFileException e) {
            System.out.println("\nDatabase creation cancelled.");
        }
    }

    private void handleDeleteCommand(String[] args, PromptIO promptIO) {
        if (args.length < 2 || args.length > 3) {
            System.out.println("Usage: delete <name> [--force]");
            return;
        }
        String name = args[1].trim();
        boolean forceFlag = false;
        if (args.length == 3) {
            String flag = args[2].trim().toLowerCase(Locale.ROOT);
            if (flag.equals("--force") || flag.equals("-f") || flag.equals("--permanent") || flag.equals("--now")) {
                forceFlag = true;
            } else {
                System.out.println("Unknown option '" + args[2] + "'. Usage: delete <name> [--force]");
                return;
            }
        }

        if (!name.matches("^[a-zA-Z0-9_-]+$")) {
            System.out.println("Invalid database name: '" + name + "'.");
            return;
        }
        AppConfig config = configManager.getConfig();
        AppConfig diskConfig;
        try {
            diskConfig = configManager.peekDiskConfig();
        } catch (Exception e) {
            System.err.println("[ERROR] config.toml currently has syntax errors or cannot be read: " + e.getMessage());
            System.err.println("Please fix or finish saving config.toml before deleting a database.");
            return;
        }
        boolean inMemory = config.getDatabases().containsKey(name);
        boolean onDiskConfig = diskConfig != null && diskConfig.getDatabases().containsKey(name);
        boolean hasDataDir = Files.exists(Path.of("databases", name));
        if (!inMemory && !onDiskConfig && !hasDataDir) {
            System.out.println("Database '" + name + "' not found in config.toml or databases/.");
            return;
        }
        if (!inMemory && !onDiskConfig) {
            System.out.println("Note: '" + name + "' is not in config.toml, but local data directory 'databases/"
                    + name + "' exists on disk.");
        }

        try {
            boolean permanent = forceFlag;
            if (!forceFlag) {
                System.out.println("Delete database '" + name + "':");
                System.out.println("  [1] Move data to 'trash/' for " + TrashManager.RETENTION_DAYS
                        + " days (auto-deleted after " + TrashManager.RETENTION_DAYS + " days) [default]");
                System.out.println("  [2] Permanently delete immediately (CANNOT be undone!)");
                System.out.println("  [c] Cancel");
                String choice = promptIO.readLine("Choose an option [1/2/c]: ").trim().toLowerCase(Locale.ROOT);
                if (choice.isEmpty() || choice.equals("1")) {
                    permanent = false;
                } else if (choice.equals("2")) {
                    permanent = true;
                } else {
                    System.out.println("Deletion cancelled.");
                    return;
                }
            }

            if (permanent) {
                System.out.println("[WARNING] This will PERMANENTLY delete database '" + name + "' and all its data!");
                String confirm = promptIO.readLine("Type '" + name + "' to confirm permanent deletion: ").trim();
                if (!confirm.equals(name)) {
                    System.out.println("Deletion cancelled.");
                    return;
                }
            } else {
                String confirm = promptIO
                        .readLine("Remove '" + name + "' from config and move its data to trash/ for "
                                + TrashManager.RETENTION_DAYS + " days? [y/N]: ")
                        .trim().toLowerCase(Locale.ROOT);
                if (!confirm.equals("y") && !confirm.equals("yes")) {
                    System.out.println("Deletion cancelled.");
                    return;
                }
            }

            DatabaseConfig oldConfig = (diskConfig != null && diskConfig.getDatabases().containsKey(name))
                    ? diskConfig.getDatabases().get(name)
                    : config.getDatabases().get(name);
            if (dbManager.isRunning(name)) {
                dbManager.stopDatabase(name);
            }

            if (inMemory || onDiskConfig) {
                if (!configManager.removeDatabase(name)) {
                    return;
                }
            }

            try {
                TrashManager.DeleteResult res = trashManager.deleteDatabaseData(name, oldConfig, permanent);
                switch (res.outcome()) {
                    case MOVED_TO_TRASH -> System.out.println("Database '" + name
                            + "' removed from config.toml and moved to 'trash/" + res.trashPath().getFileName()
                            + "'. It will be permanently deleted automatically after " + TrashManager.RETENTION_DAYS
                            + " days.");
                    case PERMANENTLY_DELETED -> System.out.println("Database '" + name
                            + "' removed from config.toml and permanently deleted.");
                    case NO_DATA_DIR -> System.out.println("Database '" + name
                            + "' removed from config.toml (no local data directory existed).");
                }
            } catch (Exception e) {
                System.err.println("Removed '" + name
                        + "' from config.toml, but failed to handle data directory 'databases/" + name + "': "
                        + e.getMessage());
            }
        } catch (UserInterruptException | EndOfFileException e) {
            System.out.println("\nDeletion cancelled.");
        }
    }

    private void handleTlsCommand(String[] args) {
        if (args.length < 2) {
            System.out.println("Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]");
            return;
        }
        boolean rotateSharedClient = false;
        boolean perDbClient = false;
        List<String> positional = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            String tok = args[i].trim();
            String lower = tok.toLowerCase(Locale.ROOT);
            if (lower.equals("--client") || lower.equals("--rotate-client")) {
                rotateSharedClient = true;
            } else if (lower.equals("--per-db-client")) {
                perDbClient = true;
            } else if (lower.startsWith("-")) {
                System.out.println("Unknown option '" + tok
                        + "'. Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]");
                return;
            } else {
                positional.add(tok);
            }
        }
        if (positional.isEmpty()) {
            System.out.println("Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]");
            return;
        }

        Set<String> subcommands = Set.of("status", "init", "rotate");
        String targetArg;
        String subcmd;
        if (positional.size() == 1) {
            if (subcommands.contains(positional.get(0).toLowerCase(Locale.ROOT))) {
                targetArg = "all";
                subcmd = positional.get(0).toLowerCase(Locale.ROOT);
            } else {
                targetArg = positional.get(0);
                subcmd = "status";
            }
        } else if (subcommands.contains(positional.get(positional.size() - 1).toLowerCase(Locale.ROOT))) {
            subcmd = positional.get(positional.size() - 1).toLowerCase(Locale.ROOT);
            targetArg = String.join(",", positional.subList(0, positional.size() - 1));
        } else if (subcommands.contains(positional.get(0).toLowerCase(Locale.ROOT))) {
            subcmd = positional.get(0).toLowerCase(Locale.ROOT);
            targetArg = String.join(",", positional.subList(1, positional.size()));
        } else if (positional.size() == 2 && !positional.get(0).contains(",") && !positional.get(1).contains(",")) {
            System.out.println("Unknown TLS subcommand '" + positional.get(1) + "'. Expected: status, init, or rotate.");
            return;
        } else if (String.join("", positional).contains(",")) {
            targetArg = String.join(",", positional);
            subcmd = "status";
        } else {
            System.out.println("Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]");
            return;
        }

        AppConfig config = configManager.getConfig();
        AppConfig diskConfig = null;
        if (subcmd.equals("init")) {
            try {
                diskConfig = configManager.peekDiskConfig();
            } catch (Exception e) {
                System.err.println("[ERROR] config.toml currently has syntax errors or cannot be read: "
                        + e.getMessage());
                System.err.println("Please fix or finish saving config.toml before initializing TLS.");
                return;
            }
        } else {
            try {
                diskConfig = configManager.peekDiskConfig();
            } catch (Exception ignored) {
                diskConfig = null;
            }
        }

        List<String> targetNames;
        if (targetArg.equalsIgnoreCase("all")) {
            Map<String, DatabaseConfig> sourceDbs = diskConfig != null ? diskConfig.getDatabases() : config.getDatabases();
            targetNames = new ArrayList<>(sourceDbs.keySet());
            if (targetNames.isEmpty()) {
                System.out.println("No databases configured in config.toml.");
                return;
            }
        } else {
            targetNames = resolveDbNames(targetArg, config, diskConfig);
            if (targetNames.isEmpty()) {
                return;
            }
        }

        TlsManager tlsManager = dbManager.getTlsManager();
        switch (subcmd) {
            case "status" -> {
                for (String name : targetNames) {
                    DatabaseConfig dbCfg = (diskConfig != null && diskConfig.getDatabases().containsKey(name))
                            ? diskConfig.getDatabases().get(name)
                            : config.getDatabases().get(name);
                    TlsManager.TlsStatus st = tlsManager.describeDatabaseTlsStatus(name, dbCfg);
                    System.out.println("\n[TLS] Database: " + st.dbName());
                    System.out.println("  Enabled:       " + (st.enabled() ? "YES" : "NO"));
                    System.out.println("  Mode:          " + (st.customCerts() ? "Custom PEM" : "Managed (Shared Root CA)"));
                    System.out.println("  TLS Version:   " + st.tlsVersion());
                    System.out.println("  Require SSL:   " + st.requireSecureTransport());
                    System.out.println("  Require X509:  " + st.requireX509() + " (mTLS)");
                    if (st.error() != null) {
                        System.out.println("  [ERROR]        " + st.error());
                    }
                    printCertStatusLine("CA Cert", st.caPath(), st.caInfo());
                    printCertStatusLine("Server Cert", st.serverCertPath(), st.serverInfo());
                    System.out.println("  Server Key:    " + formatFileStatus(st.serverKeyPath()));
                    if (st.serverInfo() != null && !st.serverInfo().sans().isEmpty()) {
                        System.out.println("  Server SANs:   " + String.join(", ", st.serverInfo().sans()));
                    } else if (!st.expectedSans().isEmpty()) {
                        System.out.println("  Expected SANs: " + String.join(", ", st.expectedSans()));
                    }
                    if (!st.customCerts()) {
                        printCertStatusLine("Client Cert", st.clientCertPath(), st.clientInfo());
                        System.out.println("  Client Key:    " + formatFileStatus(st.clientKeyPath()));
                    }
                }
                System.out.println();
            }
            case "init" -> {
                for (String name : targetNames) {
                    DatabaseConfig baseCfg = (diskConfig != null && diskConfig.getDatabases().containsKey(name))
                            ? diskConfig.getDatabases().get(name)
                            : config.getDatabases().get(name);
                    DatabaseConfig updated = baseCfg.copy();
                    updated.setSsl(true);
                    try {
                        TlsManager.TlsBundle bundle = tlsManager.ensureDatabaseTls(name, updated);
                        if (!configManager.updateDatabase(name, updated)) {
                            continue;
                        }
                        System.out.println("[TLS] Enabled TLS for '" + name + "' (" + bundle.tlsVersion() + ").");
                        if (!bundle.customCerts()) {
                            printClientCertPaths(bundle);
                        }
                        if (dbManager.isRunning(name)) {
                            System.out.println("  -> Run 'reload " + name
                                    + "' to restart the running database with TLS enabled.");
                        }
                    } catch (Exception e) {
                        System.err.println("[ERROR] Failed to initialize TLS for '" + name + "': " + e.getMessage());
                    }
                }
            }
            case "rotate" -> {
                int managedRotated = 0;
                for (String name : targetNames) {
                    DatabaseConfig dbCfg = (diskConfig != null && diskConfig.getDatabases().containsKey(name))
                            ? diskConfig.getDatabases().get(name)
                            : config.getDatabases().get(name);
                    try {
                        TlsManager.TlsBundle bundle = tlsManager.rotateDatabaseTls(
                                name, dbCfg, false, perDbClient);
                        managedRotated++;
                        if (!bundle.customCerts()) {
                            printClientCertPaths(bundle);
                        }
                        if (dbManager.isRunning(name)) {
                            System.out.println("  -> Run 'reload " + name
                                    + "' to apply rotated certificates to the running database.");
                        }
                    } catch (Exception e) {
                        System.err.println("[ERROR] Failed to rotate TLS certificates for '" + name + "': "
                                + e.getMessage());
                    }
                }
                if (rotateSharedClient && managedRotated > 0) {
                    try {
                        tlsManager.rotateSharedClientCert();
                        System.out.println("  Shared client cert: " + tlsManager.getSharedClientCertPath());
                        System.out.println("  Shared client key:  " + tlsManager.getSharedClientKeyPath());
                    } catch (Exception e) {
                        System.err.println("[ERROR] Failed to rotate shared client certificate: " + e.getMessage());
                    }
                }
            }
        }
    }

    private static void printClientCertPaths(TlsManager.TlsBundle bundle) {
        System.out.println("  CA cert:     " + bundle.caPath());
        if (bundle.clientCertPath() != null) {
            System.out.println("  Client cert: " + bundle.clientCertPath());
        }
        if (bundle.clientKeyPath() != null) {
            System.out.println("  Client key:  " + bundle.clientKeyPath());
        }
    }

    private static void printCertStatusLine(String label, Path path, TlsManager.CertInfo info) {
        String padded = String.format("%-14s ", label + ":");
        if (path == null) {
            System.out.println("  " + padded + "(not set)");
        } else if (info != null) {
            System.out.println("  " + padded + path + " (expires: " + info.formattedExpiry() + ")");
        } else if (Files.exists(path)) {
            System.out.println("  " + padded + path + " (present, could not inspect)");
        } else {
            System.out.println("  " + padded + path + " (missing)");
        }
    }

    private static String formatFileStatus(Path path) {
        if (path == null) {
            return "(not set)";
        }
        return Files.exists(path) ? path.toString() : (path + " (missing)");
    }

    private static String formatTlsLabel(DatabaseConfig db) {
        if (db == null || !db.isSsl()) {
            return "OFF";
        }
        String ver = db.getTlsVersion();
        return db.isRequireX509() ? (ver + "+mTLS") : ver;
    }

    private static boolean validateNewDbName(String name, AppConfig config, AppConfig diskConfig) {
        if (name.isEmpty() || name.length() > 64 || !name.matches("^[a-zA-Z0-9_-]+$")) {
            System.out.println("Invalid database name. Use 1-64 letters, numbers, hyphens, or underscores.");
            return false;
        }
        if (config.getDatabases().containsKey(name)
                || (diskConfig != null && diskConfig.getDatabases().containsKey(name))) {
            System.out.println("Database '" + name + "' already exists in config.toml.");
            return false;
        }
        return true;
    }

    private static int suggestFreePort(AppConfig config, AppConfig diskConfig, String engine) {
        Set<Integer> used = new java.util.HashSet<>();
        for (DatabaseConfig db : config.getDatabases().values()) {
            if (db != null) {
                used.add(db.getPort());
            }
        }
        if (diskConfig != null) {
            for (DatabaseConfig db : diskConfig.getDatabases().values()) {
                if (db != null) {
                    used.add(db.getPort());
                }
            }
        }
        String norm = DatabaseConfig.normalizeEngine(engine);
        int port = ("redis".equals(norm) || "valkey".equals(norm)) ? 6379 : ("postgresql".equals(norm) ? 5432 : 3306);
        while (used.contains(port) && port < 65535) {
            port++;
        }
        return port;
    }

    private static String findDbUsingPort(AppConfig config, AppConfig diskConfig, int port) {
        for (Map.Entry<String, DatabaseConfig> entry : config.getDatabases().entrySet()) {
            if (entry.getValue() != null && entry.getValue().getPort() == port) {
                return entry.getKey();
            }
        }
        if (diskConfig != null) {
            for (Map.Entry<String, DatabaseConfig> entry : diskConfig.getDatabases().entrySet()) {
                if (entry.getValue() != null && entry.getValue().getPort() == port) {
                    return entry.getKey();
                }
            }
        }
        return null;
    }

    private List<String> resolveDbNames(String input, AppConfig config, AppConfig newConfig) {
        if (input == null) {
            if (config.getDatabases().size() == 1) {
                return Collections.singletonList(config.getDatabases().keySet().iterator().next());
            }
            System.out.println("Please specify one or more database names separated by commas.");
            return Collections.emptyList();
        }
        List<String> validNames = new ArrayList<>();
        for (String name : input.split(",")) {
            name = name.trim();
            if (name.isEmpty() || validNames.contains(name))
                continue;
            if (config.getDatabases().containsKey(name)
                    || (newConfig != null && newConfig.getDatabases().containsKey(name))) {
                validNames.add(name);
            } else {
                System.out.println("Database '" + name + "' not found in config. Skipping.");
            }
        }
        return validNames;
    }

    private List<String> resolveDbNames(String input, AppConfig config) {
        return resolveDbNames(input, config, null);
    }

    private boolean isDbConfigChanged(DatabaseConfig oldDb, DatabaseConfig newDb) {
        if (!Objects.equals(oldDb.getEngine(), newDb.getEngine()))
            return true;
        if (oldDb.getPort() != newDb.getPort())
            return true;
        if (!Objects.equals(oldDb.getUsername(), newDb.getUsername()))
            return true;
        if (!Arrays.equals(oldDb.getPassword(), newDb.getPassword()))
            return true;
        if (!Objects.equals(oldDb.getIp(), newDb.getIp()))
            return true;
        if (!Objects.equals(oldDb.getAllowedHosts(), newDb.getAllowedHosts()))
            return true;
        if (oldDb.isSsl() != newDb.isSsl())
            return true;
        if (!Objects.equals(oldDb.getTlsVersion(), newDb.getTlsVersion()))
            return true;
        if (oldDb.isRequireSecureTransport() != newDb.isRequireSecureTransport())
            return true;
        if (oldDb.isRequireX509() != newDb.isRequireX509())
            return true;
        if (!Objects.equals(oldDb.getSslSan(), newDb.getSslSan()))
            return true;
        if (!Objects.equals(oldDb.getSslCa(), newDb.getSslCa()))
            return true;
        if (!Objects.equals(oldDb.getSslCert(), newDb.getSslCert()))
            return true;
        if (!Objects.equals(oldDb.getSslKey(), newDb.getSslKey()))
            return true;
        return false;
    }

    private Completer createCompleter() {
        return (reader, line, candidates) -> {
            int index = line.wordIndex();
            String word = line.word();
            if (index == 0) {
                String[] actions = { "create", "delete", "tls", "enable", "disable", "reload", "backup", "status",
                        "stop", "help" };
                for (String a : actions) {
                    if (a.startsWith(word.toLowerCase(Locale.ROOT)))
                        candidates.add(new Candidate(a));
                }
            } else if (index == 1) {
                String action = line.words().get(0).toLowerCase(Locale.ROOT);
                if (action.equals("enable") || action.equals("disable") || action.equals("reload")
                        || action.equals("backup") || action.equals("delete") || action.equals("tls")) {
                    String prefix = "";
                    String currentWord = word;
                    if (!action.equals("delete") && word.contains(",")) {
                        int lastComma = word.lastIndexOf(',');
                        prefix = word.substring(0, lastComma + 1);
                        currentWord = word.substring(lastComma + 1);
                    }
                    if (action.equals("tls") && prefix.isEmpty()
                            && "all".startsWith(currentWord.toLowerCase(Locale.ROOT))) {
                        candidates.add(new Candidate("all"));
                    }
                    for (String dbName : configManager.getConfig().getDatabases().keySet()) {
                        if (dbName.toLowerCase(Locale.ROOT).startsWith(currentWord.toLowerCase(Locale.ROOT))) {
                            candidates.add(new Candidate(prefix + dbName));
                        }
                    }
                }
            } else if (index == 2) {
                String action = line.words().get(0).toLowerCase(Locale.ROOT);
                if (action.equals("delete") && "--force".startsWith(word.toLowerCase(Locale.ROOT))) {
                    candidates.add(new Candidate("--force"));
                } else if (action.equals("create")) {
                    for (String flag : new String[] { "--engine", "-e" }) {
                        if (flag.startsWith(word.toLowerCase(Locale.ROOT))) {
                            candidates.add(new Candidate(flag));
                        }
                    }
                } else if (action.equals("tls")) {
                    for (String sub : new String[] { "status", "init", "rotate" }) {
                        if (sub.startsWith(word.toLowerCase(Locale.ROOT))) {
                            candidates.add(new Candidate(sub));
                        }
                    }
                }
            } else if (index >= 3) {
                String action = line.words().get(0).toLowerCase(Locale.ROOT);
                if (action.equals("create")) {
                    String prev = line.words().get(index - 1).toLowerCase(Locale.ROOT);
                    if (prev.equals("--engine") || prev.equals("-e")) {
                        for (String eng : new String[] { "mariadb", "postgresql", "redis", "valkey" }) {
                            if (eng.startsWith(word.toLowerCase(Locale.ROOT))) {
                                candidates.add(new Candidate(eng));
                            }
                        }
                    } else {
                        for (String flag : new String[] { "--engine", "-e" }) {
                            if (flag.startsWith(word.toLowerCase(Locale.ROOT))) {
                                candidates.add(new Candidate(flag));
                            }
                        }
                    }
                } else if (action.equals("tls")) {
                    for (String flag : new String[] { "--client", "--per-db-client" }) {
                        if (flag.startsWith(word.toLowerCase(Locale.ROOT))) {
                            candidates.add(new Candidate(flag));
                        }
                    }
                }
            }
        };
    }
}
