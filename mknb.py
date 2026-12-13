import json
def code(s): return {"cell_type":"code","metadata":{},"execution_count":None,"outputs":[],"source":s.strip("\n").splitlines(True)}
def md(s): return {"cell_type":"markdown","metadata":{},"source":s.splitlines(True)}
cells=[
md("# Sentinel build (Colab)\nUpload `sentinel-src.tar.gz` (contains `sentinel/` and `sentinel-app/`), run all. No key is baked in: after installing, adb push recipient.txt. Android build steps are UNVERIFIED until run."),
code('''
from google.colab import files
import os
up = files.upload()            # sentinel-src.tar.gz
name = next(iter(up))
!mkdir -p /content/w && tar xzf "{name}" -C /content/w && ls /content/w
'''),
code('''
%%bash
set -e
apt-get -qq update && apt-get -qq install -y openjdk-17-jdk-headless unzip mingw-w64 >/dev/null
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null
source $HOME/.cargo/env
rustup target add aarch64-linux-android x86_64-pc-windows-gnu
cargo install cargo-ndk --locked
echo done
'''),
code('''
%%bash
set -e
source $HOME/.cargo/env
cd /content/w/sentinel
cargo test --release 2>&1 | tail -15
'''),
code('''
%%bash
set -e
source $HOME/.cargo/env
cd /content/w/sentinel
cargo build --release --target x86_64-pc-windows-gnu --bin sentinel-verify
echo "windows verifier:"; ls -la target/x86_64-pc-windows-gnu/release/sentinel-verify.exe
'''),
code('''
%%bash
set -e
export ANDROID_HOME=/content/android-sdk; rm -rf $ANDROID_HOME; mkdir -p $ANDROID_HOME/cmdline-tools && cd $ANDROID_HOME
curl -sSfLo cl.zip https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip
unzip -q cl.zip -d tmp && mv tmp/cmdline-tools cmdline-tools/latest
ls cmdline-tools/latest/bin
yes | cmdline-tools/latest/bin/sdkmanager --licenses >/dev/null
cmdline-tools/latest/bin/sdkmanager "platforms;android-34" "build-tools;34.0.0" "ndk;26.1.10909125" >/dev/null
ls $ANDROID_HOME
'''),
code('''
%%bash
set -e
source $HOME/.cargo/env
export ANDROID_HOME=/content/android-sdk ANDROID_NDK_HOME=/content/android-sdk/ndk/26.1.10909125
cd /content/w/sentinel
cargo ndk -t arm64-v8a -o /content/w/sentinel-app/app/src/main/jniLibs build --release --features android
# CLI for Termux (aarch64 Android, no JNI)
cargo ndk -t arm64-v8a build --release --bin sentinel
cp target/aarch64-linux-android/release/sentinel /content/w/sentinel-termux
ls -la /content/w/sentinel-app/app/src/main/jniLibs/arm64-v8a
'''),
code('''
%%bash
set -e
export ANDROID_HOME=/content/android-sdk JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
cd /content && curl -sSfLo g.zip https://services.gradle.org/distributions/gradle-8.5-bin.zip && unzip -qo g.zip
cd /content/w/sentinel-app
echo "sdk.dir=$ANDROID_HOME" > local.properties
/content/gradle-8.5/bin/gradle --no-daemon assembleRelease
find . -name "*.apk"
'''),
code('''
!mkdir -p /content/out
!cp /content/w/sentinel-app/app/build/outputs/apk/release/*.apk /content/out/sentinel.apk
!cp /content/w/sentinel/target/x86_64-pc-windows-gnu/release/sentinel-verify.exe /content/out/
!cp /content/w/sentinel-termux /content/out/
!cd /content && zip -qr out.zip out
from google.colab import files; files.download("/content/out.zip")
'''),
]
nb={"cells":cells,"metadata":{"kernelspec":{"name":"python3","display_name":"Python 3"},"colab":{"provenance":[]}},"nbformat":4,"nbformat_minor":5}
json.dump(nb,open("/home/claude/sentinel-build.ipynb","w"),indent=1)
