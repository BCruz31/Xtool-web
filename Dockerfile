FROM node:22-alpine AS ocr
WORKDIR /ocr
COPY ocr/package*.json ocr/build.sh ./
RUN npm ci --ignore-scripts --no-audit --no-fund && sh build.sh
FROM swift:6.4.2-jammy AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates build-essential autoconf automake libtool-bin pkg-config libssl-dev libxml2-dev libcurl4-openssl-dev liblzma-dev zlib1g-dev zip unzip && rm -rf /var/lib/apt/lists/*
RUN set -eux; for pair in libplist:2.6.0 libimobiledevice-glue:1.3.1 libusbmuxd:2.1.0 libtatsu:1.0.4 libimobiledevice:master; do name=${pair%:*}; ref=${pair#*:}; git clone --depth 1 --branch "$ref" "https://github.com/libimobiledevice/$name.git" "/tmp/$name"; cd "/tmp/$name"; ./autogen.sh --prefix=/usr $(case "$name" in libplist|libimobiledevice) echo --without-cython;; esac); make -j2; make install; make install DESTDIR=/native; ldconfig; done
RUN git clone https://github.com/xtool-org/xtool.git /xtool && git -C /xtool checkout --detach 27c3022a2c029a18c3ce25915b4233caf823d6a0
WORKDIR /xtool
COPY signing/guard_revocation.py /tmp/guard_revocation.py
RUN python3 /tmp/guard_revocation.py /xtool
COPY signing/SigningMain.swift Sources/xtool/XTool.swift
RUN python3 -c 'from pathlib import Path; p=Path("Sources/XKit/Signer/SigningContext.swift"); s=p.read_text(); k="        public var name: String\n"; assert s.count(k)==1; p.write_text(s.replace(k,k+"\n        public init(udid: String, name: String) {\n            self.udid = udid\n            self.name = name\n        }\n"))'
RUN swift build --product xtool -j 2 && mkdir -p /out && cp .build/debug/xtool /out/xtool && /out/xtool --web-self-test | grep self_test_passed
FROM swift:6.4.2-jammy
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip openssl ca-certificates libcurl4 libxml2 libssl3 liblzma5 zlib1g && pip3 install --no-cache-dir boto3 cryptography pillow && rm -rf /var/lib/apt/lists/*
COPY --from=build /native/usr /usr
COPY --from=build /out/xtool /opt/xtool/bin/xtool
RUN ldconfig && /opt/xtool/bin/xtool --web-self-test | grep self_test_passed && useradd --create-home --uid 10001 xtool
WORKDIR /app
COPY signing/ /app/
COPY studio/ /app/studio/
RUN openssl cms -help >/dev/null 2>&1
COPY --from=ocr /ocr/public/ /app/studio/ocr/
USER xtool
ENV XTOOL_SIGNER_BINARY=/opt/xtool/bin/xtool PORT=10000 PYTHONDONTWRITEBYTECODE=1
EXPOSE 10000
CMD ["python3","render_server.py"]
