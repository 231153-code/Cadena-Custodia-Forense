FROM maven:3.9-eclipse-temurin-21 AS build

WORKDIR /workspace
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY pom.xml .
COPY src ./src
RUN mkdir -p target/native \
    && gcc -std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 \
        src/main/native/append-audit-log.c -o target/native/append-audit-log \
    && chmod 0555 target/native/append-audit-log
RUN mvn -B -DskipTests package

FROM eclipse-temurin:21-jre

WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin app \
    && install -d -o 10001 -g 10001 -m 0750 \
        /var/lib/sust-custodia/db \
        /var/lib/sust-custodia/evidence \
        /var/log/custodia \
        /usr/local/libexec/sust-custodia
COPY --from=build /workspace/target/sust-cadena-custodia-0.1.0-SNAPSHOT.jar /app/app.jar
COPY --from=build /workspace/target/native/append-audit-log \
    /usr/local/libexec/sust-custodia/append-audit-log

ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError"

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
