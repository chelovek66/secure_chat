# Отчет статического анализа безопасности (SAST / SCA)

- **Целевой каталог**: `D:\secure_chat`
- **Дата и время сканирования**: `2026-12-09T11:44:01.997505+00:00`
- **Версия анализатора**: `sastsca v1.0.0`
- **Проверено файлов кода**: 63
- **Проверено зависимостей**: 16

## Сводка по критичности уязвимостей

| Уровень критичности | Количество находок |
| :--- | :--- |
| 🚨 **CRITICAL** | **0** |
| 🔴 **HIGH** | **47** |
| 🟡 **MEDIUM** | **7** |
| 🔵 **LOW** | **0** |
| 📊 **Всего находок** | **54** (SAST: 1, SCA: 53) |

## Детализированный реестр находок

### 1. [SAST] Embedded Private Key (🔴 HIGH)
- **Правило / ID**: `SAST-001` (CWE-312)
- **Расположение**: `common/update_crypto.py`: строка 111, столбец 1
- **Фрагмент кода**:
```python
if b"-----BEGIN PRIVATE KEY-----" in data or b"-----BEGIN OPENSSH PRIVATE KEY-----" in data:
```
- **Рекомендация по устранению**: Никогда не храните закрытые криптографические ключи в открытом исходном коде.

### 2. [SCA] SCA: python-dotenv: Symlink following in set_key allows arbitrary file overwrite via cross-device rename fallback (🔴 HIGH)
- **Правило / ID**: `GHSA-mf9w-mj56-hr94`
- **Идентификатор CVE/OSV**: `CVE-2026-28684`
- **Компонент**: `python-dotenv==1.0.0` (рекомендуемая версия: `1.2.2`)
- **Расположение**: `requirements.txt`: строка 8
- **Рекомендация по устранению**: Обновите пакет 'python-dotenv' до версии 1.2.2 или выше.

### 3. [SCA] SCA: python-dotenv reads key-value pairs from a .env file and can set them as environment variables. Prior to version 1.2.... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-2270`
- **Идентификатор CVE/OSV**: `CVE-2026-28684`
- **Компонент**: `python-dotenv==1.0.0` (рекомендуемая версия: `1.2.2`)
- **Расположение**: `requirements.txt`: строка 8
- **Рекомендация по устранению**: Обновите пакет 'python-dotenv' до версии 1.2.2 или выше.

### 4. [SCA] SCA: PyJWT: PyJWKClient still amplifies unauthenticated JWKS fetches on unknown kid values (incomplete fix of CVE-2026-48524) (🔴 HIGH)
- **Правило / ID**: `GHSA-2gx3-rcp4-g85q`
- **Идентификатор CVE/OSV**: `CVE-2026-101917`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 5. [SCA] SCA: PyJWT: Unauthenticated RecursionError DoS in pre-verification payload parse (PyJWKClient.get_signing_key_from_jwt / v... (🔴 HIGH)
- **Правило / ID**: `GHSA-42vr-xj54-vc7v`
- **Идентификатор CVE/OSV**: `CVE-2026-101918`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.15.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.15.0 или выше.

### 6. [SCA] SCA: PyJWT accepts unknown `crit` header extensions (🔴 HIGH)
- **Правило / ID**: `GHSA-752w-5fwx-jx9f`
- **Идентификатор CVE/OSV**: `CVE-2026-32597`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.12.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.12.0 или выше.

### 7. [SCA] SCA: PyJWKClient: missing scheme allowlist enables CVE-2024-21643-class SSRF + token forgery via file://, ftp://, data: sc... (🔴 HIGH)
- **Правило / ID**: `GHSA-993g-76c3-p5m4`
- **Идентификатор CVE/OSV**: `CVE-2026-48522`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 8. [SCA] SCA: PyJWT: PyJWKClient follows redirects when fetching JWKS (🔴 HIGH)
- **Правило / ID**: `GHSA-9v7f-9g4p-ffgj`
- **Идентификатор CVE/OSV**: `CVE-2026-102267`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 9. [SCA] SCA: PyJWT: Asymmetric-PEM detection bypass: whitespace/line-ending-mutated public keys skip the HS/asymmetric confusion g... (🔴 HIGH)
- **Правило / ID**: `GHSA-ffc3-869f-jxw9`
- **Идентификатор CVE/OSV**: `CVE-2026-102268`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 10. [SCA] SCA: PyJWKClient unbounded JWKS endpoint requests via attacker-controlled kid values (DoS) (🔴 HIGH)
- **Правило / ID**: `GHSA-fhv5-28vv-h8m8`
- **Идентификатор CVE/OSV**: `CVE-2026-48524`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 11. [SCA] SCA: PyJWT: Non-canonical signature segments enable raw-token revocation bypass (🔴 HIGH)
- **Правило / ID**: `GHSA-hxm8-2xgr-2p9m`
- **Идентификатор CVE/OSV**: `CVE-2026-102269`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 12. [SCA] SCA: PyJWT: ReDoS vulnerability when calling the `is_pem_format` function. (🔴 HIGH)
- **Правило / ID**: `GHSA-jwrc-g2q2-pq5p`
- **Идентификатор CVE/OSV**: `CVE-2026-102270`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 13. [SCA] SCA: PyJWT: Public keys in DER form are accepted as HMAC secrets, bypassing the CVE-2022-29217 guard (🔴 HIGH)
- **Правило / ID**: `GHSA-p4g4-x82p-q773`
- **Идентификатор CVE/OSV**: `CVE-2026-102271`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 14. [SCA] SCA: PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery (🔴 HIGH)
- **Правило / ID**: `GHSA-pxh4-856f-4h89`
- **Идентификатор CVE/OSV**: `GHSA-pxh4-856f-4h89`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 15. [SCA] SCA: PyJWT: Unauthenticated DoS via unbounded Base64URL decoding of unused payload segment in b64=false detached JWS (🔴 HIGH)
- **Правило / ID**: `GHSA-w7vc-732c-9m39`
- **Идентификатор CVE/OSV**: `CVE-2026-48525`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 16. [SCA] SCA: PyJWT accepts inconsistent OKP x/d JWKs, causing public/private key identity confusion (🔴 HIGH)
- **Правило / ID**: `GHSA-x33g-cr3x-6449`
- **Идентификатор CVE/OSV**: `CVE-2026-102275`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.15.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.15.0 или выше.

### 17. [SCA] SCA: PyJWT: Public-key JWK accepted as HMAC secret enables forged HS256 tokens when mixed families are allowed (🔴 HIGH)
- **Правило / ID**: `GHSA-xgmm-8j9v-c9wx`
- **Идентификатор CVE/OSV**: `CVE-2026-48526`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 18. [SCA] SCA: pyjwt v2.10.1 was discovered to contain weak encryption. NOTE: this is disputed by the Supplier because the key lengt... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2025-183`
- **Идентификатор CVE/OSV**: `CVE-2025-45768`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `latest`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии latest или выше.

### 19. [SCA] SCA: PyJWT is a JSON Web Token implementation in Python. Prior to 2.12.0, PyJWT does not validate the crit (Critical) Head... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-120`
- **Идентификатор CVE/OSV**: `CVE-2026-32597`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.12.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.12.0 или выше.

### 20. [SCA] SCA: PyJWT is a JSON Web Token implementation in Python. Prior to 2.13.0, PyJWKClient passes its uri argument directly to ... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-175`
- **Идентификатор CVE/OSV**: `CVE-2026-48522`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 21. [SCA] SCA: PyJWT is a JSON Web Token implementation in Python. Prior to 2.13.0, PyJWKClient.get_signing_key() forces a fresh HTT... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-177`
- **Идентификатор CVE/OSV**: `CVE-2026-48524`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 22. [SCA] SCA: PyJWT is a JSON Web Token implementation in Python. From 2.8.0 to 2.12.1, when verifying detached JWS tokens using th... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-178`
- **Идентификатор CVE/OSV**: `CVE-2026-48525`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 23. [SCA] SCA: PyJWT is a JSON Web Token implementation in Python. Prior to 2.13.0, when the verifier is decoding JSON Web Tokens, w... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-179`
- **Идентификатор CVE/OSV**: `CVE-2026-48526`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.13.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.13.0 или выше.

### 24. [SCA] SCA: PyJWT: PyJWKClient still amplifies unauthenticated JWKS fetches on unknown kid values (incomplete fix of CVE-2026-48524) (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4140`
- **Идентификатор CVE/OSV**: `CVE-2026-101917`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 25. [SCA] SCA: PyJWT: Unauthenticated RecursionError DoS in pre-verification payload parse (PyJWKClient.get_signing_key_from_jwt / v... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4141`
- **Идентификатор CVE/OSV**: `CVE-2026-101918`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.15.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.15.0 или выше.

### 26. [SCA] SCA: PyJWT: PyJWKClient follows redirects when fetching JWKS (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4144`
- **Идентификатор CVE/OSV**: `CVE-2026-102267`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 27. [SCA] SCA: PyJWT: Asymmetric-PEM detection bypass: whitespace/line-ending-mutated public keys skip the HS/asymmetric confusion g... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4145`
- **Идентификатор CVE/OSV**: `CVE-2026-102268`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 28. [SCA] SCA: PyJWT: Non-canonical signature segments enable raw-token revocation bypass (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4147`
- **Идентификатор CVE/OSV**: `CVE-2026-102269`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 29. [SCA] SCA: PyJWT: ReDoS vulnerability when calling the `is_pem_format` function. (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4148`
- **Идентификатор CVE/OSV**: `CVE-2026-102270`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 30. [SCA] SCA: PyJWT: Public keys in DER form are accepted as HMAC secrets, bypassing the CVE-2022-29217 guard (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4149`
- **Идентификатор CVE/OSV**: `CVE-2026-102271`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.14.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.14.0 или выше.

### 31. [SCA] SCA: PyJWT is a Python implementation of JSON Web Token standards. From 2.1.0 until 2.15.0, PyJWT OKPAlgorithm.from_jwk in... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-4183`
- **Идентификатор CVE/OSV**: `CVE-2026-102275`
- **Компонент**: `pyjwt==2.8.0` (рекомендуемая версия: `2.15.0`)
- **Расположение**: `requirements.txt`: строка 9
- **Рекомендация по устранению**: Обновите пакет 'pyjwt' до версии 2.15.0 или выше.

### 32. [SCA] SCA: Requests vulnerable to .netrc credentials leak via malicious URLs (🔴 HIGH)
- **Правило / ID**: `GHSA-9hjg-9r4m-mvj7`
- **Идентификатор CVE/OSV**: `CVE-2024-47081`
- **Компонент**: `requests==2.31.0` (рекомендуемая версия: `2.32.4`)
- **Расположение**: `requirements.txt`: строка 13
- **Рекомендация по устранению**: Обновите пакет 'requests' до версии 2.32.4 или выше.

### 33. [SCA] SCA: Requests `Session` object does not verify requests after making first request with verify=False (🔴 HIGH)
- **Правило / ID**: `GHSA-9wx4-h78v-vm56`
- **Идентификатор CVE/OSV**: `CVE-2024-35195`
- **Компонент**: `requests==2.31.0` (рекомендуемая версия: `2.32.0`)
- **Расположение**: `requirements.txt`: строка 13
- **Рекомендация по устранению**: Обновите пакет 'requests' до версии 2.32.0 или выше.

### 34. [SCA] SCA: Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility function (🔴 HIGH)
- **Правило / ID**: `GHSA-gc5v-m9x4-r6x2`
- **Идентификатор CVE/OSV**: `CVE-2026-25645`
- **Компонент**: `requests==2.31.0` (рекомендуемая версия: `2.33.0`)
- **Расположение**: `requirements.txt`: строка 13
- **Рекомендация по устранению**: Обновите пакет 'requests' до версии 2.33.0 или выше.

### 35. [SCA] SCA: Requests vulnerable to .netrc credentials leak via malicious URLs (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-1872`
- **Идентификатор CVE/OSV**: `CVE-2024-47081`
- **Компонент**: `requests==2.31.0` (рекомендуемая версия: `2.32.4`)
- **Расположение**: `requirements.txt`: строка 13
- **Рекомендация по устранению**: Обновите пакет 'requests' до версии 2.32.4 или выше.

### 36. [SCA] SCA: Requests `Session` object does not verify requests after making first request with verify=False (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-1873`
- **Идентификатор CVE/OSV**: `CVE-2024-35195`
- **Компонент**: `requests==2.31.0` (рекомендуемая версия: `2.32.0`)
- **Расположение**: `requirements.txt`: строка 13
- **Рекомендация по устранению**: Обновите пакет 'requests' до версии 2.32.0 или выше.

### 37. [SCA] SCA: Requests is a HTTP library. Prior to version 2.33.0, the `requests.utils.extract_zipped_paths()` utility function use... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-2275`
- **Идентификатор CVE/OSV**: `CVE-2026-25645`
- **Компонент**: `requests==2.31.0` (рекомендуемая версия: `2.33.0`)
- **Расположение**: `requirements.txt`: строка 13
- **Рекомендация по устранению**: Обновите пакет 'requests' до версии 2.33.0 или выше.

### 38. [SCA] SCA: Vulnerable OpenSSL included in cryptography wheels (🔴 HIGH)
- **Правило / ID**: `GHSA-537c-gmf6-5ccf`
- **Идентификатор CVE/OSV**: `GHSA-537c-gmf6-5ccf`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `48.0.1`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 48.0.1 или выше.

### 39. [SCA] SCA: cryptography NULL pointer dereference with pkcs12.serialize_key_and_certificates when called with a non-matching cert... (🔴 HIGH)
- **Правило / ID**: `GHSA-6vqw-3v5j-54x4`
- **Идентификатор CVE/OSV**: `CVE-2024-26130`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `42.0.4`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 42.0.4 или выше.

### 40. [SCA] SCA: Vulnerable OpenSSL included in cryptography wheels (🟡 MEDIUM)
- **Правило / ID**: `GHSA-79v4-65xg-pq4g`
- **Идентификатор CVE/OSV**: `CVE-2024-12797`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `44.0.1`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 44.0.1 или выше.

### 41. [SCA] SCA: Null pointer dereference in PKCS12 parsing (🔴 HIGH)
- **Правило / ID**: `GHSA-9v9h-cgj8-h64p`
- **Идентификатор CVE/OSV**: `CVE-2024-0727`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `42.0.2`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 42.0.2 или выше.

### 42. [SCA] SCA: pyca/cryptography has a vulnerable OpenSSL included in cryptography wheels (🟡 MEDIUM)
- **Правило / ID**: `GHSA-h4gh-qq45-vh27`
- **Идентификатор CVE/OSV**: `GHSA-h4gh-qq45-vh27`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `43.0.1`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 43.0.1 или выше.

### 43. [SCA] SCA: python-cryptography: Duplicate self-signed intermediates can cause exponential path-building (🟡 MEDIUM)
- **Правило / ID**: `GHSA-jwv3-5hgf-82ww`
- **Идентификатор CVE/OSV**: `CVE-2026-69249`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `49.0.0`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 49.0.0 или выше.

### 44. [SCA] SCA: cryptography has incomplete DNS name constraint enforcement on peer names (🔴 HIGH)
- **Правило / ID**: `GHSA-m959-cc7f-wv43`
- **Идентификатор CVE/OSV**: `CVE-2026-34073`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `46.0.6`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 46.0.6 или выше.

### 45. [SCA] SCA: cryptography Vulnerable to a Subgroup Attack Due to Missing Subgroup Validation for SECT Curves (🟡 MEDIUM)
- **Правило / ID**: `GHSA-r6ph-v2qm-q3c2`
- **Идентификатор CVE/OSV**: `CVE-2026-26007`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `46.0.5`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 46.0.5 или выше.

### 46. [SCA] SCA: cryptography is a package designed to expose cryptographic primitives and recipes to Python developers. Starting in v... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2024-225`
- **Идентификатор CVE/OSV**: `CVE-2024-26130`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `42.0.4`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 42.0.4 или выше.

### 47. [SCA] SCA: Vulnerable OpenSSL included in cryptography wheels (🟡 MEDIUM)
- **Правило / ID**: `PYSEC-2026-1284`
- **Идентификатор CVE/OSV**: `CVE-2024-12797`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `44.0.1`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 44.0.1 или выше.

### 48. [SCA] SCA: Null pointer dereference in PKCS12 parsing (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-1285`
- **Идентификатор CVE/OSV**: `CVE-2024-0727`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `42.0.2`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 42.0.2 или выше.

### 49. [SCA] SCA: cryptography is a package designed to expose cryptographic primitives and recipes to Python developers. Prior to 46.0... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-2141`
- **Идентификатор CVE/OSV**: `CVE-2026-26007`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `46.0.5`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 46.0.5 или выше.

### 50. [SCA] SCA: cryptography is a package designed to expose cryptographic primitives and recipes to Python developers. Prior to vers... (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-35`
- **Идентификатор CVE/OSV**: `CVE-2026-34073`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `46.0.6`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 46.0.6 или выше.

### 51. [SCA] SCA: python-cryptography: Duplicate self-signed intermediates can cause exponential path-building (🟡 MEDIUM)
- **Правило / ID**: `PYSEC-2026-3553`
- **Идентификатор CVE/OSV**: `CVE-2026-69249`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `49.0.0`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 49.0.0 или выше.

### 52. [SCA] SCA: python-cryptography verifier accepts wildcard DNS names allowing escape from permittedSubtrees (🟡 MEDIUM)
- **Правило / ID**: `PYSEC-2026-3554`
- **Идентификатор CVE/OSV**: `CVE-2026-69248`
- **Компонент**: `cryptography==42.0.0` (рекомендуемая версия: `49.0.0`)
- **Расположение**: `requirements.txt`: строка 18
- **Рекомендация по устранению**: Обновите пакет 'cryptography' до версии 49.0.0 или выше.

### 53. [SCA] SCA: pytest has vulnerable tmpdir handling (🔴 HIGH)
- **Правило / ID**: `GHSA-6w46-j5rx-g56g`
- **Идентификатор CVE/OSV**: `CVE-2025-71176`
- **Компонент**: `pytest==8.0.0` (рекомендуемая версия: `9.0.3`)
- **Расположение**: `requirements.txt`: строка 21
- **Рекомендация по устранению**: Обновите пакет 'pytest' до версии 9.0.3 или выше.

### 54. [SCA] SCA: pytest has vulnerable tmpdir handling (🔴 HIGH)
- **Правило / ID**: `PYSEC-2026-1845`
- **Идентификатор CVE/OSV**: `CVE-2025-71176`
- **Компонент**: `pytest==8.0.0` (рекомендуемая версия: `9.0.3`)
- **Расположение**: `requirements.txt`: строка 21
- **Рекомендация по устранению**: Обновите пакет 'pytest' до версии 9.0.3 или выше.
