FROM ghcr.io/wultra/wultra-base-images:jre-semeru-25_9@sha256:8da0b6397160638a1f2b8ff53b87493f5facf93f2a3f83b7f825710d1f90273f

# Prepare environment variables
ENV LOGBACK_CONF=/opt/logback/conf \
    APP_PATH="/app/powerauth-nextstep.war" \
    CONTEXT_PATH="/powerauth-nextstep"

# Deploy and run applications
COPY powerauth-nextstep/target/powerauth-nextstep-*.war "${APP_PATH}"

COPY powerauth-nextstep/docker/conf/logback/* $LOGBACK_CONF/