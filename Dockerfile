# Images for auth-server and mcp-server, from one build. Build from the repo root:
#   docker build --target auth-server -t secure-mcp-auth:local .
#   docker build --target mcp-server  -t secure-mcp-server:local .   (the default target)
# Base images are pinned by digest (tags are mutable); the tag is kept for readability.

# --- build ---------------------------------------------------------------------------------
FROM eclipse-temurin:21-jdk-noble@sha256:43151467884a80872f6b3683c08969a8d07188ce3d0c357da52bb7e931c350c1 AS build

# The Maven wrapper verifies the SHA-256 of the Maven zip. Without unzip it switches to the
# tar.gz, whose checksum differs from the pinned one, so install unzip and keep the check.
RUN apt-get update \
 && apt-get install -y --no-install-recommends unzip \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

# Wrapper and POMs first, so editing sources does not invalidate this layer.
COPY mvnw ./
COPY .mvn/ .mvn/
COPY pom.xml ./
COPY inventory-core/pom.xml inventory-core/
COPY mcp-server/pom.xml mcp-server/
COPY auth-server/pom.xml auth-server/

COPY inventory-core/src/ inventory-core/src/
COPY mcp-server/src/ mcp-server/src/
COPY auth-server/src/ auth-server/src/

# Tests need Docker (Testcontainers) and run in CI's verify job, not inside the image build.
# The cache mount keeps downloaded dependencies between builds without putting them in a layer.
RUN --mount=type=cache,target=/root/.m2 \
    ./mvnw -B -ntp package -DskipTests \
 && for module in mcp-server auth-server; do \
      cp "$module"/target/"$module"-*.jar "$module.jar" \
      && java -Djarmode=tools -jar "$module.jar" extract --layers --launcher --destination "extracted/$module"; \
    done

# --- runtime base ----------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70 AS runtime

RUN addgroup -S -g 10001 app && adduser -S -u 10001 -G app -H -s /sbin/nologin app
WORKDIR /app
USER 10001:10001

# Heap follows the container's memory limit instead of a fixed -Xmx. Exit on OOM so the
# orchestrator restarts a clean process rather than keeping a broken one alive.
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]

# --- auth-server -------------------------------------------------------------------------------
FROM runtime AS auth-server
# Spring Boot layers, least to most often changed, so a code change only rebuilds the last.
COPY --from=build /workspace/extracted/auth-server/dependencies/ ./
COPY --from=build /workspace/extracted/auth-server/spring-boot-loader/ ./
COPY --from=build /workspace/extracted/auth-server/snapshot-dependencies/ ./
COPY --from=build /workspace/extracted/auth-server/application/ ./
EXPOSE 9000

# --- mcp-server (default) ----------------------------------------------------------------------
FROM runtime AS mcp-server
COPY --from=build /workspace/extracted/mcp-server/dependencies/ ./
COPY --from=build /workspace/extracted/mcp-server/spring-boot-loader/ ./
COPY --from=build /workspace/extracted/mcp-server/snapshot-dependencies/ ./
COPY --from=build /workspace/extracted/mcp-server/application/ ./
EXPOSE 8080
