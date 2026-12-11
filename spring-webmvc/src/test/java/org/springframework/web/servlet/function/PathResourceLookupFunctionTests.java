/*
 * Copyright 2002-2019 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.servlet.function;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.testfixture.servlet.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * @author Arjen Poutsma
 */
public class PathResourceLookupFunctionTests {

	@Test
	public void normal() throws Exception {
		ClassPathResource location =
				new ClassPathResource("org/springframework/web/servlet/function/");

		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", location);

		MockHttpServletRequest servletRequest =
				new MockHttpServletRequest("GET", "/resources/response.txt");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	public void subPath() throws Exception {
		ClassPathResource location =
				new ClassPathResource("org/springframework/web/servlet/function/");

		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", location);

		MockHttpServletRequest servletRequest =
				new MockHttpServletRequest("GET", "/resources/child/response.txt");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected =
				new ClassPathResource("org/springframework/web/servlet/function/child/response.txt")
						.getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	public void notFound() {
		ClassPathResource location =
				new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", location);

		MockHttpServletRequest servletRequest =
				new MockHttpServletRequest("GET", "/resources/foo.txt");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isFalse();
	}

	@Test
	public void encodedPathTraversal() throws Exception {
		// Use a location that must never be consulted: i.e. we're only testing upfront validations...
		Resource location = mock(Resource.class);
		given(location.createRelative(any())).willThrow(new AssertionError("Resource should not be resolved"));

		// Singly encoded
		testEncodedPathTraversal(location, "/resources/%2E%2E/testsecret/secret.txt");
		testEncodedPathTraversal(location, "/resources/%2E%2E%2Ftestsecret/secret.txt");

		// Doubly encoded
		testEncodedPathTraversal(location, "/resources/%252E%252E/testsecret/secret.txt");
		testEncodedPathTraversal(location, "/resources/%252E%252E%252Ftestsecret/secret.txt");
		testEncodedPathTraversal(location, "/resources/%252F%252F%252E%252E%252F%252F%252E%252E/testsecret/secret.txt");
	}

	private void testEncodedPathTraversal(Resource location, String requestPath) {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		MockHttpServletRequest servletRequest = new MockHttpServletRequest("GET", requestPath);
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		assertThat(function.apply(request)).isNotPresent();
	}

	@Test // CVE-2024-38816
	public void fileSystemResourceAllowed(@TempDir Path tempDir) throws Exception {
		PathResourceLookupFunction function = fileSystemLookupFunction(tempDir);

		Optional<Resource> result = function.apply(fileSystemRequest("/resources/allowed.txt"));
		assertThat(result.isPresent()).isTrue();

		File expected = tempDir.resolve("static").resolve("allowed.txt").toFile();
		assertThat(result.get().getFile().getCanonicalFile()).isEqualTo(expected.getCanonicalFile());
	}

	@Test // CVE-2024-38816
	public void fileSystemResourceEncodedDuplicateSlashTraversal(@TempDir Path tempDir) throws Exception {
		PathResourceLookupFunction function = fileSystemLookupFunction(tempDir);

		// The request URI is decoded once by UrlPathHelper, leaving "%2F%2F..%2Fsecret.txt" for the
		// lookup: "//../secret.txt" passes StringUtils.cleanPath() since ".." consumes the empty
		// segment, while java.io.File collapses "//" and resolves "static/../secret.txt"
		Optional<Resource> result = function.apply(fileSystemRequest("/resources/%252F%252F..%252Fsecret.txt"));
		assertThat(result.isPresent()).isFalse();

		result = function.apply(fileSystemRequest(
				"/resources/%252F%252F..%252F%252F..%252F" + tempDir.getFileName() + "%252Fsecret.txt"));
		assertThat(result.isPresent()).isFalse();
	}

	@Test // CVE-2024-38816
	public void fileSystemResourceEncodedBackslashTraversal(@TempDir Path tempDir) throws Exception {
		PathResourceLookupFunction function = fileSystemLookupFunction(tempDir);

		Optional<Resource> result = function.apply(fileSystemRequest("/resources/%255C%255C..%255Csecret.txt"));
		assertThat(result.isPresent()).isFalse();

		result = function.apply(fileSystemRequest("/resources/%255C%252F..%255Csecret.txt"));
		assertThat(result.isPresent()).isFalse();
	}

	@Test
	public void composeResourceLookupFunction() throws Exception {
		ClassPathResource defaultResource = new ClassPathResource("response.txt", getClass());

		Function<ServerRequest, Optional<Resource>> lookupFunction =
				new PathResourceLookupFunction("/resources/**",
						new ClassPathResource("org/springframework/web/servlet/function/"));

		Function<ServerRequest, Optional<Resource>> customLookupFunction =
				lookupFunction.andThen((Optional<Resource> optionalResource) -> {
					if (optionalResource.isPresent()) {
						return optionalResource;
					}
					else {
						return Optional.of(defaultResource);
					}
				});

		MockHttpServletRequest servletRequest = new MockHttpServletRequest("GET", "/resources/foo");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = customLookupFunction.apply(request);
		assertThat(result.isPresent()).isTrue();

		assertThat(result.get().getFile()).isEqualTo(defaultResource.getFile());
	}


	private static PathResourceLookupFunction fileSystemLookupFunction(Path tempDir) throws IOException {
		Path location = Files.createDirectory(tempDir.resolve("static"));
		Files.write(location.resolve("allowed.txt"), "allowed".getBytes(StandardCharsets.UTF_8));
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		return new PathResourceLookupFunction("/resources/**", new FileSystemResource(location.toString() + "/"));
	}

	private static ServerRequest fileSystemRequest(String path) {
		MockHttpServletRequest servletRequest = new MockHttpServletRequest("GET", path);
		return new DefaultServerRequest(servletRequest, Collections.emptyList());
	}

}
