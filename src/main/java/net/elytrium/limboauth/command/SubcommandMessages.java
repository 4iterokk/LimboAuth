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
import java.util.Map;
import java.util.regex.Pattern;
import net.elytrium.commons.kyori.serialization.Serializers;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;

/**
 * Sends the messages of the /limboauth subcommands.
 */
final class SubcommandMessages {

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

  private SubcommandMessages() {

  }

  static void send(CommandSource source, String message) {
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
}
