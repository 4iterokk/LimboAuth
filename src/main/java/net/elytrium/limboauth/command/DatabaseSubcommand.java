/*
 * Copyright (C) 2021 - 2025 Elytrium
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package net.elytrium.limboauth.command;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.ConsoleCommandSource;
import java.nio.file.Path;
import java.text.MessageFormat;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import net.elytrium.commons.kyori.serialization.Serializers;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.dependencies.DatabaseLibrary;
import net.elytrium.limboauth.transfer.DatabaseTransfer;
import net.elytrium.limboauth.transfer.DatabaseTransfer.Endpoint;
import net.elytrium.limboauth.transfer.DatabaseTransfer.Mode;
import net.elytrium.limboauth.transfer.DatabaseTransfer.Result;

/**
 * /limboauth database &lt;info|export|import&gt; [type] [skip|replace|wipe] [confirm],
 * /limboauth database importsql &lt;file&gt; [skip|replace|wipe] [confirm].
 */
final class DatabaseSubcommand {

  private static final String INFO = "info";
  private static final String EXPORT = "export";
  private static final String IMPORT = "import";
  private static final String IMPORT_SQL = "importsql";
  private static final String CONFIRM = "confirm";
  private static final List<String> ACTIONS = List.of(INFO, EXPORT, IMPORT, IMPORT_SQL);

  // &#rrggbb or &<code>
  private static final Pattern LEGACY_CODE = Pattern.compile("&#([0-9a-fA-F]{6})|&([0-9a-fk-orA-FK-OR])");
  private static final Map<Character, String> MINIMESSAGE_TAGS = Map.ofEntries(
      Map.entry('0', "black"),
      Map.entry('1', "dark_blue"),
      Map.entry('2', "dark_green"),
      Map.entry('3', "dark_aqua"),
      Map.entry('4', "dark_red"),
      Map.entry('5', "dark_purple"),
      Map.entry('6', "gold"),
      Map.entry('7', "gray"),
      Map.entry('8', "dark_gray"),
      Map.entry('9', "blue"),
      Map.entry('a', "green"),
      Map.entry('b', "aqua"),
      Map.entry('c', "red"),
      Map.entry('d', "light_purple"),
      Map.entry('e', "yellow"),
      Map.entry('f', "white"),
      Map.entry('k', "obfuscated"),
      Map.entry('l', "bold"),
      Map.entry('m', "strikethrough"),
      Map.entry('n', "underlined"),
      Map.entry('o', "italic"),
      Map.entry('r', "reset")
  );

  private DatabaseSubcommand() {

  }

  /**
   * Tab completion.
   *
   * @param args full arguments, args[0] is "database".
   */
  static List<String> suggest(String[] args) {
    if (args.length == 2) {
      return filter(ACTIONS.stream(), args[1]);
    }

    if (args.length > 2 && (EXPORT.equalsIgnoreCase(args[1]) || IMPORT.equalsIgnoreCase(args[1]))) {
      Stream<String> options = Stream.of(
          DatabaseTransfer.SUPPORTED_TYPES.stream().map(type -> type.name().toLowerCase(Locale.ROOT)),
          Arrays.stream(Mode.values()).map(mode -> mode.name().toLowerCase(Locale.ROOT)),
          Stream.of(CONFIRM)
      ).flatMap(stream -> stream);
      return filter(options, args[args.length - 1]);
    }

    if (args.length > 3 && IMPORT_SQL.equalsIgnoreCase(args[1])) {
      Stream<String> options = Stream.concat(Arrays.stream(Mode.values()).map(mode -> mode.name().toLowerCase(Locale.ROOT)), Stream.of(CONFIRM));
      return filter(options, args[args.length - 1]);
    }

    return List.of();
  }

  static void execute(LimboAuth plugin, CommandSource source, String[] args) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    String action = args.length > 1 ? args[1].toLowerCase(Locale.ROOT) : "";
    if (!ACTIONS.contains(action)) {
      send(source, MessageFormat.format(strings.DATABASE_USAGE,
          typeName(Settings.IMP.DATABASE.STORAGE_TYPE), typeName(Settings.IMP.DATABASE_TRANSFER.STORAGE_TYPE)));
      return;
    }

    if (IMPORT_SQL.equals(action)) {
      importSql(plugin, source, args);
      return;
    }

    DatabaseTransfer transfer = plugin.getDatabaseTransfer();
    DatabaseLibrary typeOverride = null;
    Mode mode = Mode.SKIP;
    boolean confirmed = false;
    for (int i = 2; i < args.length; ++i) {
      String arg = args[i];
      Mode parsedMode = Mode.fromString(arg);
      if (CONFIRM.equalsIgnoreCase(arg)) {
        confirmed = true;
      } else if (parsedMode != null) {
        mode = parsedMode;
      } else {
        typeOverride = parseType(arg);
        if (typeOverride == null) {
          send(source, MessageFormat.format(strings.DATABASE_UNSUPPORTED_TYPE, arg, DatabaseTransfer.supportedTypesString()));
          return;
        }
      }
    }

    Endpoint active = transfer.activeEndpoint();
    Endpoint other = transfer.transferEndpoint(typeOverride);
    for (DatabaseLibrary type : List.of(active.type(), other.type())) {
      if (!DatabaseTransfer.SUPPORTED_TYPES.contains(type)) {
        send(source, MessageFormat.format(strings.DATABASE_UNSUPPORTED_TYPE, typeName(type), DatabaseTransfer.supportedTypesString()));
        return;
      }
    }

    if (INFO.equals(action)) {
      info(plugin, transfer, source, active, other);
      return;
    }

    boolean export = EXPORT.equals(action);
    Endpoint from = export ? active : other;
    Endpoint to = export ? other : active;
    if (from.isSameDatabase(to)) {
      send(source, strings.DATABASE_SAME);
      return;
    }

    // replace and wipe can destroy data in the target database.
    if (mode != Mode.SKIP && !confirmed) {
      String command = "/limboauth database " + action + " " + typeName(other.type()) + " " + mode.name().toLowerCase(Locale.ROOT) + " " + CONFIRM;
      send(source, MessageFormat.format(strings.DATABASE_CONFIRM, action, from.display(), to.display(), mode.name().toLowerCase(Locale.ROOT), command));
      return;
    }

    Mode finalMode = mode;
    run(plugin, source, from.display(), to, mode,
        listener -> transfer.transfer(from, to, finalMode, Settings.IMP.DATABASE_TRANSFER.BATCH_SIZE, listener));
  }

  private static void importSql(LimboAuth plugin, CommandSource source, String[] args) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    if (args.length < 3) {
      send(source, MessageFormat.format(strings.DATABASE_USAGE,
          typeName(Settings.IMP.DATABASE.STORAGE_TYPE), typeName(Settings.IMP.DATABASE_TRANSFER.STORAGE_TYPE)));
      return;
    }

    String fileName = args[2];
    Mode mode = Mode.SKIP;
    boolean confirmed = false;
    for (int i = 3; i < args.length; ++i) {
      Mode parsedMode = Mode.fromString(args[i]);
      if (CONFIRM.equalsIgnoreCase(args[i])) {
        confirmed = true;
      } else if (parsedMode != null) {
        mode = parsedMode;
      } else {
        send(source, MessageFormat.format(strings.DATABASE_USAGE,
            typeName(Settings.IMP.DATABASE.STORAGE_TYPE), typeName(Settings.IMP.DATABASE_TRANSFER.STORAGE_TYPE)));
        return;
      }
    }

    // Only files inside the plugin folder can be read.
    Path dataDirectory = plugin.getDataDirectory().toAbsolutePath().normalize();
    Path file = dataDirectory.resolve(fileName).normalize();
    if (!file.startsWith(dataDirectory) || file.equals(dataDirectory)) {
      send(source, MessageFormat.format(strings.DATABASE_SQL_FILE_INVALID, fileName));
      return;
    }

    DatabaseTransfer transfer = plugin.getDatabaseTransfer();
    Endpoint active = transfer.activeEndpoint();
    if (!DatabaseTransfer.SUPPORTED_TYPES.contains(active.type())) {
      send(source, MessageFormat.format(strings.DATABASE_UNSUPPORTED_TYPE, typeName(active.type()), DatabaseTransfer.supportedTypesString()));
      return;
    }

    if (mode != Mode.SKIP && !confirmed) {
      String command = "/limboauth database " + IMPORT_SQL + " " + fileName + " " + mode.name().toLowerCase(Locale.ROOT) + " " + CONFIRM;
      send(source, MessageFormat.format(strings.DATABASE_CONFIRM, IMPORT, fileName, active.display(), mode.name().toLowerCase(Locale.ROOT), command));
      return;
    }

    Mode finalMode = mode;
    run(plugin, source, fileName, active, mode,
        listener -> transfer.importSql(file, active, finalMode, Settings.IMP.DATABASE_TRANSFER.BATCH_SIZE, listener));
  }

  private static void run(LimboAuth plugin, CommandSource source, String fromDisplay, Endpoint to, Mode mode, TransferTask task) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    DatabaseTransfer transfer = plugin.getDatabaseTransfer();
    if (!transfer.tryLock()) {
      send(source, strings.DATABASE_ALREADY_RUNNING);
      return;
    }

    broadcast(plugin, source, MessageFormat.format(strings.DATABASE_STARTED, fromDisplay, to.display(), mode.name().toLowerCase(Locale.ROOT)));
    plugin.getServer().getScheduler().buildTask(plugin, () -> {
      try {
        Result result = task.run((processed, total) -> broadcast(plugin, source, MessageFormat.format(strings.DATABASE_PROGRESS,
            String.valueOf(processed), String.valueOf(total))));

        if (to.active()) {
          // Cached sessions and premium states may not match the imported accounts anymore.
          plugin.clearAuthCaches();
        }

        broadcast(plugin, source, MessageFormat.format(strings.DATABASE_SUCCESSFUL,
            String.valueOf(result.total()), String.valueOf(result.inserted()), String.valueOf(result.updated()),
            String.valueOf(result.skipped()), String.format(Locale.ROOT, "%.1f", result.millis() / 1000.0), to.display()));
        if (!to.active()) {
          broadcast(plugin, source, MessageFormat.format(strings.DATABASE_SWITCH_HINT, typeName(to.type())));
        }
      } catch (Throwable throwable) {
        LimboAuth.getLogger().error("Database transfer from {} to {} failed.", fromDisplay, to.display(), throwable);
        broadcast(plugin, source, MessageFormat.format(strings.DATABASE_FAILED, rootMessage(throwable)));
      } finally {
        transfer.unlock();
      }
    }).schedule();
  }

  private static void info(LimboAuth plugin, DatabaseTransfer transfer, CommandSource source, Endpoint active, Endpoint other) {
    plugin.getServer().getScheduler().buildTask(plugin, () -> {
      for (Endpoint endpoint : List.of(active, other)) {
        String count;
        try {
          long accounts = transfer.count(endpoint);
          count = accounts == -1 ? "-" : String.valueOf(accounts);
        } catch (Throwable throwable) {
          count = "error: " + rootMessage(throwable);
        }

        send(source, MessageFormat.format(Settings.IMP.MAIN.STRINGS.DATABASE_INFO_LINE,
            endpoint.active() ? "database" : "database-transfer", endpoint.display(), count));
      }
    }).schedule();
  }

  private static DatabaseLibrary parseType(String value) {
    return DatabaseTransfer.SUPPORTED_TYPES.stream()
        .filter(type -> type.name().equalsIgnoreCase(value))
        .findFirst()
        .orElse(null);
  }

  private static String typeName(DatabaseLibrary type) {
    return type.name().toLowerCase(Locale.ROOT);
  }

  private static String rootMessage(Throwable throwable) {
    Throwable cause = throwable;
    while (cause.getCause() != null && cause.getCause() != cause) {
      cause = cause.getCause();
    }

    return cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage();
  }

  private static void send(CommandSource source, String message) {
    source.sendMessage(LimboAuth.getSerializer().deserialize(adaptLegacyCodes(message)));
  }

  /**
   * The default messages use "&amp;" color codes, which only the LEGACY_AMPERSAND serializer understands.
   * Converts them to the format of the configured serializer, so the messages are colored with any of them.
   */
  private static String adaptLegacyCodes(String message) {
    Serializers serializer = Settings.IMP.SERIALIZER;
    if (serializer == Serializers.MINIMESSAGE) {
      return LEGACY_CODE.matcher(message).replaceAll(match -> {
        String hex = match.group(1);
        return hex != null ? "<#" + hex + ">" : "<" + MINIMESSAGE_TAGS.get(Character.toLowerCase(match.group(2).charAt(0))) + ">";
      });
    } else if (serializer == Serializers.LEGACY_SECTION) {
      return LEGACY_CODE.matcher(message).replaceAll(match -> {
        String hex = match.group(1);
        if (hex == null) {
          return "§" + match.group(2);
        }

        StringBuilder builder = new StringBuilder("§x");
        for (char c : hex.toCharArray()) {
          builder.append('§').append(c);
        }

        return builder.toString();
      });
    }

    return message;
  }

  /**
   * Sends the message to the executor and, if the executor is a player, to the console too.
   */
  private static void broadcast(LimboAuth plugin, CommandSource source, String message) {
    send(source, message);
    if (!(source instanceof ConsoleCommandSource)) {
      send(plugin.getServer().getConsoleCommandSource(), message);
    }
  }

  @FunctionalInterface
  private interface TransferTask {

    Result run(DatabaseTransfer.ProgressListener listener) throws Exception;
  }

  private static List<String> filter(Stream<String> options, String prefix) {
    return options.filter(option -> option.regionMatches(true, 0, prefix, 0, prefix.length())).distinct().collect(Collectors.toList());
  }
}
