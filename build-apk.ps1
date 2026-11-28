$ErrorActionPreference = 'Stop'

$projDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$sdkRoot = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { Join-Path (Split-Path -Parent $projDir) '.android-sdk' }

$jdkHome = $env:JAVA_HOME
if (-not $jdkHome) {
  $javacCmd = Get-Command javac -ErrorAction SilentlyContinue
  if ($javacCmd) { $jdkHome = Split-Path -Parent (Split-Path -Parent $javacCmd.Source) }
}
if (-not $jdkHome -or -not (Test-Path "$jdkHome\bin\javac.exe")) {
  throw "JDK not found. Please set JAVA_HOME to a JDK 17 installation."
}

$env:JAVA_HOME = $jdkHome
$env:PATH = "$jdkHome\bin;$env:PATH"

$androidJar = "$sdkRoot\platforms\android-34\android.jar"
$buildTools = "$sdkRoot\build-tools\34.0.0"
$aapt2 = "$buildTools\aapt2.exe"
$d8 = "$buildTools\d8.bat"
$zipalign = "$buildTools\zipalign.exe"
$apksigner = "$buildTools\apksigner.bat"

$buildDir = "$projDir\build"
if (Test-Path $buildDir) { Remove-Item -Recurse -Force $buildDir }
New-Item -ItemType Directory -Force -Path "$buildDir\gen", "$buildDir\classes", "$buildDir\dex" | Out-Null

Write-Host "[1/6] Compiling resources with aapt2..."
& $aapt2 compile --dir "$projDir\res" -o "$buildDir\res.zip"
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }

Write-Host "[2/6] Linking resources and assets..."
& $aapt2 link `
  -I $androidJar `
  --manifest "$projDir\AndroidManifest.xml" `
  --java "$buildDir\gen" `
  -A "$projDir\assets" `
  --min-sdk-version 24 `
  --target-sdk-version 34 `
  -o "$buildDir\base.apk" `
  "$buildDir\res.zip"
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

Write-Host "[3/6] Compiling Java sources..."
$javaFiles = @(
  Get-ChildItem -Recurse -Path "$buildDir\gen" -Filter "*.java" | Select-Object -ExpandProperty FullName
  Get-ChildItem -Recurse -Path "$projDir\src" -Filter "*.java" | Select-Object -ExpandProperty FullName
)
& "$jdkHome\bin\javac.exe" -encoding UTF-8 -source 1.8 -target 1.8 -classpath $androidJar -d "$buildDir\classes" @javaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

Write-Host "[4/6] Converting bytecode to DEX with d8..."
$classFiles = Get-ChildItem -Recurse -Path "$buildDir\classes" -Filter "*.class" | Select-Object -ExpandProperty FullName
& $d8 --min-api 24 --lib $androidJar --output "$buildDir\dex" @classFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

Write-Host "[5/6] Packaging classes.dex & aligning APK..."
python -c "
import zipfile, shutil
shutil.copyfile(r'$buildDir\base.apk', r'$buildDir\unaligned.apk')
with zipfile.ZipFile(r'$buildDir\unaligned.apk', 'a', compression=zipfile.ZIP_DEFLATED) as zf:
    zf.write(r'$buildDir\dex\classes.dex', 'classes.dex')
"
if ($LASTEXITCODE -ne 0) { throw "zip classes.dex failed" }

& $zipalign -f -p 4 "$buildDir\unaligned.apk" "$buildDir\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

Write-Host "[6/6] Signing APK (v1 + v2 + v3)..."
$keystore = if ($env:KEYSTORE_PATH) { $env:KEYSTORE_PATH } else { "$projDir\textcipher.keystore" }
$storePass = if ($env:KEYSTORE_PASS) { $env:KEYSTORE_PASS } else { "textcipher123" }
$keyAlias = if ($env:KEY_ALIAS) { $env:KEY_ALIAS } else { "textcipher" }

if (-not (Test-Path $keystore)) {
  & "$jdkHome\bin\keytool.exe" -genkeypair `
    -keystore $keystore `
    -storepass $storePass `
    -keypass $storePass `
    -alias $keyAlias `
    -keyalg RSA `
    -keysize 2048 `
    -validity 10000 `
    -dname "CN=TextCipher Pro, OU=Mobile, O=Antigravity, L=Shanghai, ST=SH, C=CN"
  if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
}

$outApk = Join-Path (Split-Path -Parent $projDir) "TextCipher-AES.apk"
& $apksigner sign `
  --ks $keystore `
  --ks-pass "pass:$storePass" `
  --key-pass "pass:$storePass" `
  --ks-key-alias $keyAlias `
  --out $outApk `
  "$buildDir\aligned.apk"
if ($LASTEXITCODE -ne 0) { throw "apksigner sign failed" }

Write-Host "BUILD SUCCESS: $outApk"
Get-Item $outApk | Select-Object FullName, @{N='SizeKB';E={[math]::Round($_.Length/1KB,2)}}
