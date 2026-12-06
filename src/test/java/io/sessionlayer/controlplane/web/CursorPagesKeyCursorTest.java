package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class CursorPagesKeyCursorTest {

	@Test
	void aKeyRoundTrips() {
		for (String key : new String[]{"alice@corp.example", "Zo\u00eb \u00c5ngstr\u00f6m", "tab\there",
				"a".repeat(2000), "\uD83D\uDD11"}) {
			String cursor = CursorPages.encodeKeyCursor(key);
			assertThat(cursor).matches("[A-Za-z0-9_-]+");
			assertThat(CursorPages.decodeKeyCursor(cursor)).isEqualTo(key);
		}
	}

	@Test
	void noCursorIsNoKey() {
		assertThat(CursorPages.decodeKeyCursor(null)).isNull();
		assertThat(CursorPages.decodeKeyCursor("")).isNull();
		assertThat(CursorPages.decodeKeyCursor("  ")).isNull();
	}

	@Test
	void aCursorThatCannotBeAKeyIsMalformed() {
		String[] malformed = {"not base64!", "not-a-cursor", encode(new byte[]{(byte) 0xC3, 0x28}),
				encode(new byte[]{(byte) 0xED, (byte) 0xA0, (byte) 0x80}),
				encode("a\0b".getBytes(StandardCharsets.UTF_8)), encode(new byte[]{0})};
		for (String cursor : malformed) {
			assertThatThrownBy(() -> CursorPages.decodeKeyCursor(cursor)).as(cursor)
					.isInstanceOfSatisfying(ApiProblemException.class,
							problem -> assertThat(problem.type()).isEqualTo(ApiProblemType.MALFORMED))
					.hasMessage("invalid pagination cursor");
		}
	}

	private static String encode(byte[] bytes) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}
}
