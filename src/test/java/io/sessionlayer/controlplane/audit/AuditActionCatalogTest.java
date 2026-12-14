package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.recording.SftpAuditPolicy;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * The audit {@code action} vocabulary is a closed contract,
 * {@code contracts/audit/actions.md}: every action the source can write is
 * catalogued, and every catalogued action outside "Reserved" is still written,
 * so neither an undocumented action nor a stale entry can ship.
 *
 * <p>
 * Actions are the dotted string literals in {@code src/main/java}, plus the
 * {@code sftp.*} family {@link SftpAuditPolicy} builds at run time. A dotted
 * literal that is not an action must be listed in {@link #NOT_ACTIONS}, so a
 * new one is a decision, not an accident.
 */
class AuditActionCatalogTest {

	private static final Path CATALOG = Path.of("contracts/audit/actions.md");
	private static final Path SOURCES = Path.of("src/main/java");

	private static final Pattern ACTION = Pattern.compile("[a-z][a-z0-9_]*(\\.[a-z0-9_]+)+");
	private static final Pattern CATALOG_ROW = Pattern.compile("^\\| `([a-z0-9_.]+)` \\|", Pattern.MULTILINE);

	private static final Set<String> NOT_ACTIONS = Set.of("audit.forward", "cp.authorize", "cp.cert_sign",
			"service.name", "io.sessionlayer.controlplane", "auth.token");
	/**
	 * Catalogued before the code that writes it lands; remove with the change that
	 * writes it.
	 */
	private static final Set<String> CATALOGUED_AHEAD_OF_CODE = Set.of();
	private static final List<String> NOT_ACTION_PREFIXES = List.of("sessionlayer.", "spring.");

	@Test
	void everyActionTheSourceCanWriteIsCatalogued() throws IOException {
		assertThat(emitted()).as("actions written but missing from %s", CATALOG).isSubsetOf(catalogued(false));
	}

	@Test
	void everyCataloguedActionOutsideReservedIsStillWritten() throws IOException {
		Set<String> expected = new TreeSet<>(catalogued(false));
		expected.removeAll(CATALOGUED_AHEAD_OF_CODE);
		assertThat(expected).as("catalogued in %s but written nowhere", CATALOG).isSubsetOf(emitted());
	}

	@Test
	void actionsCataloguedAheadOfCodeAreCataloguedAndNotWrittenYet() throws IOException {
		// Set arithmetic rather than containsAll, which refuses an empty list.
		Set<String> uncatalogued = new TreeSet<>(CATALOGUED_AHEAD_OF_CODE);
		uncatalogued.removeAll(catalogued(false));
		assertThat(uncatalogued).as("ahead of code but not catalogued in %s", CATALOG).isEmpty();
		Set<String> written = new TreeSet<>(emitted());
		written.retainAll(CATALOGUED_AHEAD_OF_CODE);
		assertThat(written).as("written now: remove from CATALOGUED_AHEAD_OF_CODE").isEmpty();
	}

	@Test
	void reservedActionsAreNotWrittenYet() throws IOException {
		assertThat(catalogued(true)).isNotEmpty().doesNotContainAnyElementsOf(emitted());
	}

	private static Set<String> emitted() throws IOException {
		Set<String> actions = new TreeSet<>();
		try (Stream<Path> files = Files.walk(SOURCES)) {
			for (Path file : files.filter(f -> f.toString().endsWith(".java")).toList()) {
				for (String literal : stringLiterals(Files.readString(file))) {
					if (ACTION.matcher(literal).matches() && !NOT_ACTIONS.contains(literal)
							&& NOT_ACTION_PREFIXES.stream().noneMatch(literal::startsWith)) {
						actions.add(literal);
					}
				}
			}
		}
		for (String operation : SftpAuditPolicy.operations()) {
			actions.add("sftp." + operation);
		}
		return actions;
	}

	private static Set<String> catalogued(boolean reserved) throws IOException {
		String text = Files.readString(CATALOG);
		int split = text.indexOf("\n## Reserved\n");
		assertThat(split).as("%s has a Reserved section", CATALOG).isPositive();
		Matcher rows = CATALOG_ROW.matcher(reserved ? text.substring(split) : text.substring(0, split));
		Set<String> actions = new TreeSet<>();
		while (rows.find()) {
			actions.add(rows.group(1));
		}
		return actions;
	}

	/**
	 * The string literals of a Java source, skipping comments, chars and text
	 * blocks (SQL).
	 */
	static Set<String> stringLiterals(String source) {
		Set<String> literals = new TreeSet<>();
		int i = 0;
		while (i < source.length()) {
			char c = source.charAt(i);
			if (source.startsWith("//", i)) {
				i = endOf(source, '\n', i);
			} else if (source.startsWith("/*", i)) {
				int end = source.indexOf("*/", i + 2);
				i = end < 0 ? source.length() : end + 2;
			} else if (source.startsWith("\"\"\"", i)) {
				int end = source.indexOf("\"\"\"", i + 3);
				i = end < 0 ? source.length() : end + 3;
			} else if (c == '\'') {
				i = closing(source, '\'', i + 1) + 1;
			} else if (c == '"') {
				int end = closing(source, '"', i + 1);
				literals.add(source.substring(i + 1, end));
				i = end + 1;
			} else {
				i++;
			}
		}
		return literals;
	}

	private static int closing(String source, char quote, int from) {
		int i = from;
		while (i < source.length() && source.charAt(i) != quote) {
			i += source.charAt(i) == '\\' ? 2 : 1;
		}
		return Math.min(i, source.length() - 1);
	}

	private static int endOf(String source, char terminator, int from) {
		int end = source.indexOf(terminator, from);
		return end < 0 ? source.length() : end;
	}
}
