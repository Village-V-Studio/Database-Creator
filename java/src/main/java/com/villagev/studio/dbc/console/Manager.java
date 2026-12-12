package com.villagev.studio.dbc.console;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TimeZone;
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
                @Override
                public String readLine(String prompt) {
                    LineReader wizardReader = LineReaderBuilder.builder().terminal(terminal).build();
                    LogManager.setLineReader(wizardReader);
                    try {
                        return wizardReader.readLine(prompt);
                    } finally {
                        LogManager.setLineReader(lineReader);
                    }
                }

                @Override
                public String readPassword(String prompt) {
                    LineReader wizardReader = LineReaderBuilder.builder().terminal(terminal).build();
                    LogManager.setLineReader(wizardReader);
                    try {
                        return wizardReader.readLine(prompt, '*');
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
                    if (!processCommand(line, terminalPrompt)) {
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
            System.out.println("  create [name]         - Create a new database interactively");
            System.out.println("  delete <name> [-f]    - Delete a database (7-day trash or permanent with -f)");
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
                        try {
                            manualBackupExecutor.submit(() -> {
                                for (String name : names) {
                                    backupManager.runBackup(name, config.getDatabases().get(name), config, true);
                                }
                            });
                            System.out.println("Backup process started in background...");
                        } catch (RejectedExecutionException e) {
                            System.out.println("Backup queue is full. Please wait for current backups to finish.");
                        }
                    }
                }
                break;
            case "reload":
                System.out.println("Reloading configuration...");
                if (!configManager.loadConfig()) {
                    break;
                }
                AppConfig newConfig = configManager.getConfig();
                try {
                    ZoneId zoneId = LogManager.resolveZoneId(newConfig.getTimeZone());
                    TimeZone.setDefault(TimeZone.getTimeZone(zoneId));
                } catch (Exception e) {
                    System.out.println("[WARNING] Invalid time-zone in config.toml: '" + newConfig.getTimeZone()
                            + "' — keeping previous timezone.");
                }
                LogManager.updateConfig(newConfig.isLogs(), newConfig.getLogLevel());
                LogManager.debug("Log level updated to: " + newConfig.getLogLevel().toUpperCase());
                if (targets != null) {
                    for (String name : resolveDbNames(targets, config, newConfig)) {
                        if (!config.getDatabases().containsKey(name)) {
                            System.out.println("Starting new database: " + name + "...");
                            dbManager.startDatabase(name, newConfig.getDatabases().get(name));
                        } else if (!newConfig.getDatabases().containsKey(name)) {
                            System.out.println("Database " + name + " was removed from config. Stopping it.");
                            if (dbManager.isRunning(name)) {
                                dbManager.stopDatabase(name);
                            }
                        } else if (isDbConfigChanged(config.getDatabases().get(name),
                                newConfig.getDatabases().get(name))) {
                            System.out.println("Reloading database: " + name + " (config changed)...");
                            if (dbManager.isRunning(name)) {
                                dbManager.stopDatabase(name);
                            }
                            dbManager.startDatabase(name, newConfig.getDatabases().get(name));
                        } else {
                            System.out.println("Database " + name + " config unchanged. Skipping.");
                        }
                    }
                } else {
                    for (String oldName : config.getDatabases().keySet()) {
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
                        boolean isRunning = dbManager.isRunning(name);
                        if (newDbConfig.isAutoStart() || isRunning) {
                            if (!config.getDatabases().containsKey(name)) {
                                System.out.println("Starting new database: " + name + "...");
                                dbManager.startDatabase(name, newDbConfig);
                            } else if (isDbConfigChanged(config.getDatabases().get(name), newDbConfig)) {
                                System.out.println("Reloading database: " + name + " (config changed)...");
                                if (isRunning) {
                                    dbManager.stopDatabase(name);
                                }
                                dbManager.startDatabase(name, newDbConfig);
                            } else if (!isRunning && newDbConfig.isAutoStart()
                                    && !config.getDatabases().get(name).isAutoStart()) {
                                System.out.println("Starting database: " + name + " (auto-start enabled)...");
                                dbManager.startDatabase(name, newDbConfig);
                            }
                        }
                    }
                }
                break;
            case "status":
                System.out.println("\n-------------------------------------------------------------");
                System.out.printf("%-20s %-10s %-10s %-15s\n", "Name", "Status", "Port", "Auto-Backup");
                System.out.println("-------------------------------------------------------------");
                for (Map.Entry<String, DatabaseConfig> entry : config.getDatabases().entrySet()) {
                    String name = entry.getKey();
                    DatabaseConfig dbConfig = entry.getValue();
                    String state = dbManager.isRunning(name) ? "[RUNNING]" : "[STOPPED]";
                    System.out.printf("%-20s %-10s %-10s %-15s\n", name, state, dbConfig.getPort(),
                            dbConfig.isAutoBackup());
                }
                System.out.println("-------------------------------------------------------------");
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
        if (args.length > 2) {
            System.out.println("Usage: create [name]");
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
            if (args.length == 2) {
                name = args[1].trim();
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

            String ip;
            while (true) {
                String rawIp = promptIO.readLine("IP address [127.0.0.1]: ").trim();
                ip = rawIp.isEmpty() ? "127.0.0.1" : rawIp;
                String normalized = DatabaseManager.normalizeBindAddress(ip);
                if (normalized.matches("^[a-zA-Z0-9.:_-]+$") || normalized.equals("%")) {
                    break;
                }
                System.out.println("Invalid IP address or hostname. Please try again.");
            }

            int suggestedPort = suggestFreePort(config, diskConfig);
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

            String username;
            while (true) {
                String rawUser = promptIO.readLine("Username [root]: ").trim();
                username = rawUser.isEmpty() ? "root" : rawUser;
                if (username.matches("^[a-zA-Z0-9_]+$")) {
                    break;
                }
                System.out.println("Username must only contain alphanumeric characters and underscores.");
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

            DatabaseConfig newDb = new DatabaseConfig();
            newDb.setIp(ip);
            newDb.setPort(port);
            newDb.setUsername(username);
            newDb.setPassword(password);
            newDb.setAutoStart(autoStart);
            newDb.setAutoBackup(autoBackup);
            newDb.setBackupInterval(backupInterval);
            newDb.setMaxLocalBackups(maxLocalBackups);

            if (!configManager.addDatabase(name, newDb)) {
                return;
            }

            System.out.println("Database '" + name + "' successfully added to config.toml! (IP: " + ip + ", Port: "
                    + port + ", User: " + username + ")");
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

    private static boolean validateNewDbName(String name, AppConfig config, AppConfig diskConfig) {
        if (name.isEmpty() || !name.matches("^[a-zA-Z0-9_-]+$")) {
            System.out.println("Invalid database name. Only letters, numbers, hyphens, and underscores are allowed.");
            return false;
        }
        if (config.getDatabases().containsKey(name)
                || (diskConfig != null && diskConfig.getDatabases().containsKey(name))) {
            System.out.println("Database '" + name + "' already exists in config.toml.");
            return false;
        }
        return true;
    }

    private static int suggestFreePort(AppConfig config, AppConfig diskConfig) {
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
        int port = 3306;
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
        if (oldDb.getPort() != newDb.getPort())
            return true;
        if (!Objects.equals(oldDb.getUsername(), newDb.getUsername()))
            return true;
        if (!Arrays.equals(oldDb.getPassword(), newDb.getPassword()))
            return true;
        if (!Objects.equals(oldDb.getIp(), newDb.getIp()))
            return true;
        return false;
    }

    private Completer createCompleter() {
        return (reader, line, candidates) -> {
            int index = line.wordIndex();
            String word = line.word();
            if (index == 0) {
                String[] actions = { "create", "delete", "enable", "disable", "reload", "backup", "status", "stop",
                        "help" };
                for (String a : actions) {
                    if (a.startsWith(word.toLowerCase(Locale.ROOT)))
                        candidates.add(new Candidate(a));
                }
            } else if (index == 1) {
                String action = line.words().get(0).toLowerCase(Locale.ROOT);
                if (action.equals("enable") || action.equals("disable") || action.equals("reload")
                        || action.equals("backup") || action.equals("delete")) {
                    String prefix = "";
                    String currentWord = word;
                    if (!action.equals("delete") && word.contains(",")) {
                        int lastComma = word.lastIndexOf(',');
                        prefix = word.substring(0, lastComma + 1);
                        currentWord = word.substring(lastComma + 1);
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
                }
            }
        };
    }
}
