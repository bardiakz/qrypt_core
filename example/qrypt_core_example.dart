import 'package:qrypt_core/qrypt_core.dart';

Future<void> main() async {
  QryptCore.initialize();

  final aesKey = generateRandomAesKey(length: 32);
  final handler = InputHandler();

  final encrypted = await handler.handleProcess(
    Qrypt.withTag(
        text: 'Hello, qrypt_core!',
        encryption: EncryptionMethod.aesGcm,
        compression: CompressionMethod.gZip,
        obfuscation: ObfuscationMethod.en2v2,
        sign: SignMethod.none,
        useTag: true,
      )
      ..customKey = aesKey
      ..useCustomKey = true,
  );

  final decrypted = await handler.handleDeProcess(
    null,
    Qrypt.autoDecrypt(text: encrypted.text)
      ..customKey = aesKey
      ..useCustomKey = true,
    true,
  );

  print('Encrypted: ${encrypted.text}');
  print('Decrypted: ${decrypted.text}');

  MemoryWiper.wipeQrypt(encrypted);
  MemoryWiper.wipeQrypt(decrypted);
}
