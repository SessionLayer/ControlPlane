package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import org.junit.jupiter.api.Test;

/**
 * The gRPC plane listens on 9443 out of the box: the port the image EXPOSEs and
 * the Gateway's {@code cp_mtls_endpoint} and the Agent's {@code --cp-endpoint}
 * default to. The code default, the shipped configuration and the image must
 * agree, or a bare image publishes a port nothing listens on.
 */
class GrpcPortDefaultTest {

	private static final int GRPC_PORT = 9443;

	@Test
	void theCodeDefaultIs9443() {
		assertThat(new MtlsProperties().getServer().getPort()).isEqualTo(GRPC_PORT);
	}

	@Test
	void theShippedConfigurationListensOn9443() throws IOException {
		Properties properties = new Properties();
		properties.load(new StringReader(Files.readString(Path.of("src/main/resources/application.properties"))));

		assertThat(properties.getProperty("sessionlayer.mtls.server.port")).isEqualTo(Integer.toString(GRPC_PORT));
	}

	@Test
	void theImageExposesThePortTheApplicationListensOn() throws IOException {
		assertThat(Files.readAllLines(Path.of("deploy/Dockerfile")))
				.anyMatch(line -> line.startsWith("EXPOSE ") && line.contains(" " + GRPC_PORT));
	}
}
