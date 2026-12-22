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

import com.j256.ormlite.stmt.QueryBuilder;
import com.j256.ormlite.stmt.Where;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.Player;
import java.sql.SQLException;
import java.text.MessageFormat;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import net.elytrium.commons.velocity.commands.SuggestUtils;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.handler.AuthSessionHandler;
import net.elytrium.limboauth.model.RegisteredPlayer;
import net.elytrium.limboauth.model.SQLRuntimeException;

/**
 * /limboauth check &lt;player&gt;.
 */
final class CheckSubcommand {

  private static final String IP_PERMISSION = "limboauth.admin.check.ip";
  private static final long MAX_SAME_IP_ACCOUNTS = 10;
  private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT);

  private CheckSubcommand() {

  }

  /**
   * Tab completion.
   *
   * @param args full arguments, args[0] is "check".
   */
  static List<String> suggest(LimboAuth plugin, String[] args) {
    // The index is 1-based, SuggestUtils returns nothing if it differs from the arguments amount.
    return SuggestUtils.suggestPlayers(plugin.getServer(), args, 2);
  }

  static void execute(LimboAuth plugin, CommandSource source, String[] args) {
    if (args.length != 2) {
      SubcommandMessages.send(source, Settings.IMP.MAIN.STRINGS.CHECK_USAGE);
      return;
    }

    String nickname = args[1];
    boolean showIp = Settings.IMP.MAIN.COMMAND_PERMISSION_STATE.CHECK_IP.hasPermission(source, IP_PERMISSION);
    plugin.getServer().getScheduler().buildTask(plugin, () -> {
      try {
        check(plugin, source, nickname, showIp);
      } catch (SQLException | SQLRuntimeException e) {
        LimboAuth.getLogger().error("Unable to check account {}.", nickname, e);
        SubcommandMessages.send(source, Settings.IMP.MAIN.STRINGS.ERROR_OCCURRED);
      }
    }).schedule();
  }

  private static void check(LimboAuth plugin, CommandSource source, String nickname, boolean showIp) throws SQLException {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    RegisteredPlayer account = AuthSessionHandler.fetchInfo(plugin.getPlayerDao(), nickname);
    if (account == null) {
      send(source, strings.CHECK_NOT_FOUND, nickname);
      return;
    }

    // Queried before sending anything, so a database error doesn't leave a partial report.
    final List<String> sameIpAccounts = findSameIpAccounts(plugin, account);
    boolean premium = account.getHash().isEmpty();

    send(source, strings.CHECK_HEADER, account.getNickname());
    send(source, strings.CHECK_TYPE, premium ? strings.CHECK_TYPE_PREMIUM : strings.CHECK_TYPE_PASSWORD);
    send(source, strings.CHECK_TOTP, account.getTotpToken().isEmpty() ? strings.CHECK_TOTP_DISABLED : strings.CHECK_TOTP_ENABLED);
    send(source, strings.CHECK_REG_DATE, formatDate(account.getRegDate()));
    // Accounts that have never logged in (e.g. created by /forceregister) have the creation time there, but no login IP.
    send(source, strings.CHECK_LOGIN_DATE, account.getLoginIp().isEmpty() ? strings.CHECK_UNKNOWN : formatDate(account.getLoginDate()));
    if (!premium) {
      send(source, strings.CHECK_PASSWORD_DATE, formatDate(account.getTokenIssuedAt()));
    }

    send(source, strings.CHECK_STATUS, getStatus(plugin, account));
    Long sessionStart = plugin.getSessionStartTime(account.getLowercaseNickname());
    send(source, strings.CHECK_SESSION,
        sessionStart == null ? strings.CHECK_SESSION_NONE : MessageFormat.format(strings.CHECK_SESSION_ACTIVE, formatAgo(sessionStart)));

    if (showIp) {
      send(source, strings.CHECK_REG_IP, account.getIP().isEmpty() ? strings.CHECK_UNKNOWN : account.getIP());
      send(source, strings.CHECK_LOGIN_IP, account.getLoginIp().isEmpty() ? strings.CHECK_UNKNOWN : account.getLoginIp());
    }

    send(source, strings.CHECK_SAME_IP, formatSameIpAccounts(sameIpAccounts));
  }

  /**
   * Finds other accounts which registration or last login IP matches one of the account IPs.
   *
   * @return up to {@link #MAX_SAME_IP_ACCOUNTS} + 1 nicknames, the extra one means that there are more accounts.
   */
  private static List<String> findSameIpAccounts(LimboAuth plugin, RegisteredPlayer account) throws SQLException {
    List<String> ips = Stream.of(account.getIP(), account.getLoginIp())
        .filter(ip -> !ip.isEmpty())
        .distinct()
        .collect(Collectors.toList());
    if (ips.isEmpty()) {
      return List.of();
    }

    QueryBuilder<RegisteredPlayer, String> query = plugin.getPlayerDao().queryBuilder();
    query.selectColumns(RegisteredPlayer.NICKNAME_FIELD, RegisteredPlayer.LOWERCASE_NICKNAME_FIELD);
    Where<RegisteredPlayer, String> where = query.where();
    where.in(RegisteredPlayer.IP_FIELD, ips).or().in(RegisteredPlayer.LOGIN_IP_FIELD, ips);
    where.and().ne(RegisteredPlayer.LOWERCASE_NICKNAME_FIELD, account.getLowercaseNickname());
    query.orderBy(RegisteredPlayer.LOWERCASE_NICKNAME_FIELD, true);
    query.limit(MAX_SAME_IP_ACCOUNTS + 1);
    return query.query().stream().map(RegisteredPlayer::getNickname).collect(Collectors.toList());
  }

  private static String formatSameIpAccounts(List<String> nicknames) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    if (nicknames.isEmpty()) {
      return strings.CHECK_SAME_IP_NONE;
    }

    String joined = nicknames.stream().limit(MAX_SAME_IP_ACCOUNTS).collect(Collectors.joining(", "));
    return nicknames.size() > MAX_SAME_IP_ACCOUNTS ? MessageFormat.format(strings.CHECK_SAME_IP_MORE, joined) : joined;
  }

  private static String getStatus(LimboAuth plugin, RegisteredPlayer account) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    AuthSessionHandler handler = plugin.getAuthenticatingPlayer(account.getNickname());
    if (handler != null) {
      return handler.isTotpState() ? strings.CHECK_STATUS_TOTP : strings.CHECK_STATUS_LOGIN;
    }

    Optional<Player> player = plugin.getServer().getPlayer(account.getNickname());
    if (player.isEmpty()) {
      return strings.CHECK_STATUS_OFFLINE;
    }

    return player.get().getCurrentServer()
        .map(server -> MessageFormat.format(strings.CHECK_STATUS_ONLINE, server.getServerInfo().getName()))
        .orElse(strings.CHECK_STATUS_CONNECTING);
  }

  private static String formatDate(long millis) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    // The getters return Long.MIN_VALUE if there is no value in the database.
    if (millis <= 0) {
      return strings.CHECK_UNKNOWN;
    }

    String date = DATE_FORMAT.format(Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()));
    return MessageFormat.format(strings.CHECK_DATE, date, formatAgo(millis));
  }

  private static String formatAgo(long millis) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    long seconds = Math.max(0, TimeUnit.MILLISECONDS.toSeconds(System.currentTimeMillis() - millis));
    if (seconds < 60) {
      return MessageFormat.format(strings.CHECK_AGO_SECONDS, String.valueOf(seconds));
    } else if (seconds < TimeUnit.HOURS.toSeconds(1)) {
      return MessageFormat.format(strings.CHECK_AGO_MINUTES, String.valueOf(TimeUnit.SECONDS.toMinutes(seconds)));
    } else if (seconds < TimeUnit.DAYS.toSeconds(1)) {
      return MessageFormat.format(strings.CHECK_AGO_HOURS, String.valueOf(TimeUnit.SECONDS.toHours(seconds)));
    } else {
      return MessageFormat.format(strings.CHECK_AGO_DAYS, String.valueOf(TimeUnit.SECONDS.toDays(seconds)));
    }
  }

  private static void send(CommandSource source, String message, String argument) {
    SubcommandMessages.send(source, MessageFormat.format(message, argument));
  }
}
