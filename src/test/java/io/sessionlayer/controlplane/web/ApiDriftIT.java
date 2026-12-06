package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.support.AbstractAuthIT;
import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpMethod;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.reactive.function.server.HandlerFunction;
import org.springframework.web.reactive.function.server.RequestPredicate;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.support.RouterFunctionMapping;
import org.springframework.web.reactive.result.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.util.pattern.PathPattern;
import org.yaml.snakeyaml.Yaml;
import reactor.core.publisher.Mono;

/**
 * The API drift gate: every route the application serves is an operation of the
 * vendored OpenAPI document, and every operation is answered by code written
 * for it. A generated interface's default method answers 501, so a route only
 * it serves is not implemented. The routes come from the running application's
 * handler mappings, annotated controllers and router functions alike, so a
 * route added either way is seen. Actuator endpoints are another mapping and
 * another surface, and are not compared.
 */
class ApiDriftIT extends AbstractAuthIT {

	private static final Path SPEC = Path.of("contracts/openapi/openapi.yaml");

	private static final Set<String> OPERATION_KEYS = Set.of("get", "put", "post", "delete", "patch", "head", "options",
			"trace");

	/**
	 * Specified, and implemented by another work item: revoking every pin of an
	 * identity (W-38), staged CA rotation (W-48) and the audit chain verification
	 * (W-85). Remove an entry once code answers it.
	 */
	private static final Set<String> SPECIFIED_AHEAD_OF_CODE = Set.of("DELETE /v1/pins", "POST /v1/cas/{caId}/drain",
			"POST /v1/cas/{caId}/promote", "GET /v1/audit-chain/verification");

	@Autowired
	List<RequestMappingHandlerMapping> annotatedMappings;

	@Autowired
	List<RouterFunctionMapping> functionalMappings;

	@Test
	void everyServedRouteIsSpecified() throws IOException {
		Set<String> undocumented = new TreeSet<>(served().keySet());
		undocumented.removeAll(specified());
		assertThat(undocumented).as("served but missing from %s", SPEC).isEmpty();
	}

	@Test
	void everySpecifiedOperationIsImplemented() throws IOException {
		Set<String> missing = specified();
		missing.removeAll(implemented());
		missing.removeAll(SPECIFIED_AHEAD_OF_CODE);
		assertThat(missing).as("in %s, but answered by a generated 501 default or by nothing", SPEC).isEmpty();
	}

	@Test
	void theSpecifiedAheadExceptionIsStillNeeded() throws IOException {
		assertThat(SPECIFIED_AHEAD_OF_CODE).as("specified ahead of the code, but now implemented: drop the exception")
				.isSubsetOf(specified()).doesNotContainAnyElementsOf(implemented());
	}

	private Set<String> implemented() {
		Set<String> routes = new TreeSet<>();
		served().forEach((route, written) -> {
			if (written) {
				routes.add(route);
			}
		});
		return routes;
	}

	/** Every served route, and whether code written for it answers it. */
	private Map<String, Boolean> served() {
		Map<String, Boolean> routes = new TreeMap<>();
		for (RequestMappingHandlerMapping mapping : annotatedMappings) {
			mapping.getHandlerMethods().forEach((info, handler) -> {
				Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
				assertThat(methods).as("%s answers every HTTP method", handler).isNotEmpty();
				boolean written = !handler.getMethod().getDeclaringClass().isInterface();
				for (PathPattern pattern : info.getPatternsCondition().getPatterns()) {
					for (RequestMethod method : methods) {
						routes.merge(route(method.name(), pattern.getPatternString()), written, Boolean::logicalOr);
					}
				}
			});
		}
		for (RouterFunctionMapping mapping : functionalMappings) {
			RouterFunction<?> functions = mapping.getRouterFunction();
			if (functions != null) {
				functions.accept(new RouteReader(routes));
			}
		}
		return routes;
	}

	@SuppressWarnings("unchecked")
	private static Set<String> specified() throws IOException {
		Map<String, Object> document;
		try (Reader reader = Files.newBufferedReader(SPEC)) {
			document = new Yaml().load(reader);
		}
		Set<String> operations = new TreeSet<>();
		((Map<String, Map<String, Object>>) document.get("paths")).forEach((path, item) -> item.keySet().stream()
				.filter(OPERATION_KEYS::contains).forEach(method -> operations.add(route(method, path))));
		return operations;
	}

	/** {@code METHOD /path}, with path variables reduced to {@code {}}. */
	private static String route(String method, String path) {
		return method.toUpperCase(Locale.ROOT) + " " + path.replaceAll("\\{[^}]*}", "{}");
	}

	/**
	 * Reads routes made of an HTTP method and a path. Anything it cannot read fails
	 * the test rather than being skipped.
	 */
	private static final class RouteReader implements RouterFunctions.Visitor, RequestPredicates.Visitor {

		private final Map<String, Boolean> routes;

		private final Set<String> methods = new TreeSet<>();

		private final List<String> paths = new ArrayList<>();

		RouteReader(Map<String, Boolean> routes) {
			this.routes = routes;
		}

		@Override
		public void route(RequestPredicate predicate, HandlerFunction<?> handlerFunction) {
			methods.clear();
			paths.clear();
			predicate.accept(this);
			assertThat(methods).as("router function route %s names its HTTP method", predicate).isNotEmpty();
			assertThat(paths).as("router function route %s names one path", predicate).hasSize(1);
			methods.forEach(method -> routes.merge(ApiDriftIT.route(method, paths.get(0)), true, Boolean::logicalOr));
		}

		@Override
		public void startNested(RequestPredicate predicate) {
			throw new AssertionError("nested router functions are not read yet: " + predicate);
		}

		@Override
		public void endNested(RequestPredicate predicate) {
		}

		@Override
		public void resources(Function<ServerRequest, Mono<Resource>> lookupFunction) {
			throw new AssertionError("resource router functions are not read yet");
		}

		@Override
		public void attributes(Map<String, Object> attributes) {
		}

		@Override
		public void unknown(RouterFunction<?> routerFunction) {
			throw new AssertionError("unreadable router function: " + routerFunction);
		}

		@Override
		public void method(Set<HttpMethod> httpMethods) {
			httpMethods.forEach(method -> methods.add(method.name()));
		}

		@Override
		public void path(String pattern) {
			paths.add(pattern);
		}

		@Override
		public void pathExtension(String extension) {
			throw new AssertionError("path-extension predicates are not read yet: " + extension);
		}

		// These narrow a route; they never add one.
		@Override
		public void header(String name, String value) {
		}

		@Override
		public void queryParam(String name, String value) {
		}

		@Override
		public void version(String version) {
		}

		@Override
		public void startAnd() {
		}

		@Override
		public void and() {
		}

		@Override
		public void endAnd() {
		}

		@Override
		public void startOr() {
			throw new AssertionError("OR predicates are not read yet");
		}

		@Override
		public void or() {
		}

		@Override
		public void endOr() {
		}

		@Override
		public void startNegate() {
			throw new AssertionError("negated predicates are not read yet");
		}

		@Override
		public void endNegate() {
		}

		@Override
		public void unknown(RequestPredicate predicate) {
			throw new AssertionError("unreadable request predicate: " + predicate);
		}
	}
}
