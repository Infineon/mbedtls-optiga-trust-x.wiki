# mbedTLS example integration of the <br/> OPTIGA™ Trust X for ESP32

<a name="top"></a>

[tocstart]: # (toc start)

  * [Prerequisites](#prerequisites)
  * [Introduction](#introduction)
  * [Project Structure](#project_structure)
  * [Setup overview](#setup_overview)
  * [How we use OPTIGA™ Trust X with mbedTLS](#howto_mbedtls)
  * [Transport Layer Security Protocol (TLS)](#tls)
      * [Introduction to TLS](#tls_intro) 
      * [Generic TLS 1.2 handshake](#tls_generic_flow) 
  * [Setting up TLS Client](#setting_up_tls_client)
      * [Getting the code](#getting_the_code)
      * [Work with the code](#work_with_project)    
          * [Preconditions](#preconditions)
          * [OPTIGA™ Trust X Configuration](#trustx_configuration)
          * [WiFi Configuration](#wifi_configuration)
          * [Build](#build_project)
          * [Flash](#flash_project)
  * [Setting up TLS Server](#setting_up_tls_server)
      * [WiFi configuration for Raspberry Pi](#configuration_linux)
      * [OpenSSL Configuration for Raspberry Pi](#configuration_openssl_linux)
  * [Testing](#testing)

[tocend]: # (toc end)

<a name="prerequisites"></a>
## Prerequisites
This example makes use of Espressif IoT Development Framework Version **3.1**. Before completing other steps of this manual, please ensure that you can build and run a hello_world example on your ESP32 device. For this please refer to the [Getting Started Guide](https://docs.espressif.com/projects/esp-idf/en/stable/get-started/).

You can configure exact connections between your ESP32 sample and the OPTIGA™ Trust X during the [configuration phase](#trustx_configuration)

_**Note: This example was tested with the ESP IDF Version 3.1**_

<a name="introduction"></a>
## Introduction
[mbed TLS](https://tls.mbed.org/) (previously PolarSSL) is a wide-known implementation of the [TLS and SSL](https://en.wikipedia.org/wiki/Transport_Layer_Security) protocols and the respective cryptographic algorithms. It is dual-licensed with the Apache License version 2.0 (with GPLv2 also available).

<a name="project_structure"></a>
## Project structure
The repository comprises an integrated git submodule from the OPTIGA™ Trust X Application Notes Framework [repository][optiga_repo], and example for Espressif IoT Development Framework 

<a name="setup_overview"></a>
## Setup overview
One possible setup is depicted below:


[Top](#top)

<a name="howto_mbedtls"></a>
## How we use OPTIGA™ Trust X with mbedTLS
Even though this particular example demonstrated a TLS connection using WiFi-chip ESP32, the way how mbedTLS is used here is generic for all mbedTLS capable systems.
If you consider the following code snippet to generate Shared Secret using Elliptic Curve Diffie-Hellman key deriviation algorithm from mbedTLS version [12.13.1](https://github.com/ARMmbed/mbedtls/tree/mbedtls-2.13.1) you will see:
```c
#if !defined(MBEDTLS_ECDH_COMPUTE_SHARED_ALT)
/*
 * Compute shared secret (SEC1 3.3.1)
 */
int mbedtls_ecdh_compute_shared( mbedtls_ecp_group *grp, mbedtls_mpi *z,
                         const mbedtls_ecp_point *Q, const mbedtls_mpi *d,
                         int (*f_rng)(void *, unsigned char *, size_t),
                         void *p_rng )
{
    int ret;
    mbedtls_ecp_point P;

    mbedtls_ecp_point_init( &P );

    /*
     * Make sure Q is a valid pubkey before using it
     */
    MBEDTLS_MPI_CHK( mbedtls_ecp_check_pubkey( grp, Q ) );

    MBEDTLS_MPI_CHK( mbedtls_ecp_mul( grp, &P, d, Q, f_rng, p_rng ) );

    if( mbedtls_ecp_is_zero( &P ) )
    {
        ret = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
        goto cleanup;
    }

    MBEDTLS_MPI_CHK( mbedtls_mpi_copy( z, &P.X ) );

cleanup:
    mbedtls_ecp_point_free( &P );

    return( ret );
}
#endif /* MBEDTLS_ECDH_COMPUTE_SHARED_ALT */
```

where the condition `#if !defined(MBEDTLS_ECDH_COMPUTE_SHARED_ALT)` checks whether a user has defined the macro `MBEDTLS_ECDH_COMPUTE_SHARED_ALT`, if so a compiler should consider including an **alt*ernative function implementation. By defining somewhere in the code the substituting function, the user can include it's own implementation for the Shared Secret Generation. For instance, below you can see how the same is done with OPTIGA™ Trust X

```c
#ifdef MBEDTLS_ECDH_COMPUTE_SHARED_ALT
/*
 * Compute shared secret (SEC1 3.3.1)
 */
int mbedtls_ecdh_compute_shared( mbedtls_ecp_group *grp, mbedtls_mpi *z,
                               const mbedtls_ecp_point *Q, const mbedtls_mpi *d,
                               int (*f_rng)(void *, unsigned char *, size_t),
                               void *p_rng )
{
    uint32_t status;
    public_key_from_host_t publickey;
    uint8_t public_key_out[100];
    size_t public_key_length;
    uint8_t buf[100];

    //Step1: Prepare the public key material as expected by security chip
    //checking gid against the supported curves of OPTIGA Trust X
    if( (grp->id == MBEDTLS_ECP_DP_SECP256R1) || (grp->id  == MBEDTLS_ECP_DP_SECP384R1))
    {
    	grp->id == MBEDTLS_ECP_DP_SECP256R1 ? (publickey.curve = OPTIGA_ECC_NIST_P_256)
                                            : (publickey.curve = OPTIGA_ECC_NIST_P_384);

		mbedtls_ecp_point_write_binary(grp, Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &public_key_length, &public_key_out[3], 100);

	if(publickey.curve == OPTIGA_ECC_NIST_P_256)
        {
            public_key_out[0] = 0x03;
            public_key_out[1] = 0x42;
            public_key_out[2] = 0x00;
        }
        else
        {
            public_key_out[0] = 0x03;
            public_key_out[1] = 0x62;
            public_key_out[2] = 0x00;
        }

	publickey.public_key = public_key_out;
	publickey.length = public_key_length + 3;

        //Invoke optiga command to generate shared secret and store in the OID/buffer.
        status = optiga_crypt_ecdh(OPTIGA_KEY_STORE_ID_E0F3, &publickey, 1, buf);

        if ( status != OPTIGA_LIB_SUCCESS )
        {
            status = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
        }

	mbedtls_mpi_read_binary( z, buf, mbedtls_mpi_size( &grp->P ) );
    }
    else
    {
        //error state set indicates unexpected gid to OPTIGA Trust X
        status = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }

    return status;
}
#endif
```
The latter function demonstrate how a user can generate a shared secret using a provided public key component and internal private key with the `optiga_crypt_ecdh()` function.
This and other alternative mbedTLS functions you can find in the OPTIGA™ Trust X Application Note Framework (ANF) used in this example [<anf_root>/examples/mbedtls_port](https://github.com/Infineon/optiga-trust-x/tree/master/examples/mbedtls_port)

<a name="tls"></a>
## Transport Layer Security Protocol (TLS)

<a name="tls_intro"></a>
### Introduction to TLS
This section is an excerpt from the protocol standard ([RFC5246](https://tools.ietf.org/html/rfc5246)).
   The primary goal of the TLS protocol is to provide privacy and data
   integrity between two communicating applications.  The protocol is
   composed of two layers: the TLS Record Protocol and the TLS Handshake
   Protocol.  At the lowest level, layered on top of some reliable
   transport protocol (e.g., TCP [TCP]), is the TLS Record Protocol.
   The TLS Record Protocol provides connection security that has two
   basic properties:

   -  The connection is private.  Symmetric cryptography is used for
      data encryption (e.g., AES [AES], RC4 [SCH], etc.).  The keys for
      this symmetric encryption are generated uniquely for each
      connection and are based on a secret negotiated by another
      protocol (such as the TLS Handshake Protocol).  The Record
      Protocol can also be used without encryption.

   -  The connection is reliable.  Message transport includes a message
      integrity check using a keyed MAC.  Secure hash functions (e.g.,
      SHA-1, etc.) are used for MAC computations.  The Record Protocol
      can operate without a MAC, but is generally only used in this mode
      while another protocol is using the Record Protocol as a transport
      for negotiating security parameters.

   The TLS Record Protocol is used for encapsulation of various higher-
   level protocols.  One such encapsulated protocol, the TLS Handshake
   Protocol, allows the server and client to authenticate each other and
   to negotiate an encryption algorithm and cryptographic keys before
   the application protocol transmits or receives its first byte of
   data.  The TLS Handshake Protocol provides connection security that
   has three basic properties:

   -  The peer's identity can be authenticated using asymmetric, or
      public key, cryptography (e.g., RSA [RSA], DSA [DSS], etc.).  This
      authentication can be made optional, but is generally required for
      at least one of the peers.

   -  The negotiation of a shared secret is secure: the negotiated
      secret is unavailable to eavesdroppers, and for any authenticated
      connection the secret cannot be obtained, even by an attacker who
      can place himself in the middle of the connection.

   -  The negotiation is reliable: no attacker can modify the
      negotiation communication without being detected by the parties to
      the communication.
   One advantage of TLS is that it is application protocol independent.
   Higher-level protocols can layer on top of the TLS protocol
   transparently.  The TLS standard, however, does not specify how
   protocols add security with TLS; the decisions on how to initiate TLS
   handshaking and how to interpret the authentication certificates
   exchanged are left to the judgment of the designers and implementors
   of protocols that run on top of TLS.

[Top](#top)

<a name="tls_generic_flow"></a>
### Generic TLS 1.2 handshake

The figure below depicts TLS message flights for full Handshake.

```
      Client                                               Server

      ClientHello                  -------->
                                                      ServerHello
                                                     Certificate*
                                               ServerKeyExchange*
                                              CertificateRequest*
                                   <--------      ServerHelloDone
      Certificate*
      ClientKeyExchange
      CertificateVerify*
      [ChangeCipherSpec]
      Finished                     -------->
                                               [ChangeCipherSpec]
                                   <--------             Finished
      Application Data             <------->     Application Data

```
<MessageType>* - optional

[Top](#top)

<a name="setting_up_tls_client"></a>
## Setting Up TLS Client

<a name="getting_the_code"></a>
### Getting the code
There are several ways to get the code:
1) clone the repository with the [Git GUI](https://gitforwindows.org/) by issuing the following command
```console
foo@bar:~$ git clone --recursive https://github.com/Infineon/mbedtls-optiga-trust-x.git
```
_Important: please don't forget to use `--recursive` option, as this will automatically download the OPTIGA™ Trust X Application Notes Framework_

[Top](#top)
<a name="work_with_project"></a>
### Work with the code

<a name="preconditions"></a>
#### Preconditions
The latter code works as a standalone example for ESP-IDF. In order to build it please ensure you have all environemnt variables properly configured, such as: `IDF_PATH=<path in Linux notation till the ESP IDF; e.g./c/Users/Infineon/git/esp-idf/>` and `PATH=<path to the xtensa toolchain; e.g. /opt/xtensa-esp32-elf/bin:$PATH>`. You can check whether they are properly set by issuing
```console
Infineon@User MINGW32 ~
$ echo $PATH
/opt/xtensa-esp32-elf/bin:$PATH>
```
and
```console
Infineon@User MINGW32 ~
$ echo $IDF_PATH
/c/Users/Infineon/git/esp-idf/>
```
<a name="trustx_configuration"></a>
#### OPTIGA™ Trust X Configuration
You can configure your OPTIGA™ Trust X by using `make menuconfig` command within the root project folder (which you have downloaded). The configuration is located under \<make menuconfig\>->OPTIGA(TM) Trust X->
There are multiple configurable options:
1. I2C pinout configuration
    * Switch on i2c init for OPTIGA(TM) Trust X. You need this in case if you have I2C interface configured somewhere in the system. Default - On
    * SCL pin number. Default - GPIO 22
    * SDA pin number. Default - GPIO 21
    * Software Reset pin number. Default - GPIO 23
    * Master Instance on ESP. Default - 0
    * I2C Baudrate. Default - 400kHz
2. Select a certificate slot for authentication (four slots are available). Default - first slot (0xE0E0)  
3. Select a private key slot for authentication (four slots are available). Default - first slot (0xE0F0)

[Top](#top)

<a name="wifi_configuration"></a>
#### WiFi Configuration
Similar to OPTIGA(TM) Trust X configuration you can enter required WiFi password and SSID

[Top](#top)
<a name="build_project"></a>
#### Build
As with a standard ESP-IDF example type in `make` in order to build the project

[Top](#top)

<a name="flash_project"></a>
#### Flash
As with a standard ESP-IDF example type in `make flash monitor` in order to build the project and start viewing debug messages (for instance like [below](#Testing)) 

[Top](#top)

<a name="setting_up_tls_server"></a>
## Setting up TLS Server

<a name="establishing_communication"></a>
### Network interface configuration
<a name="configuration_linux"></a>
#### Raspberry Pi
If your are new to Raspberry Pi, please read this introductory material: [Getting started with the Raspberry Pi](https://projects.raspberrypi.org/en/projects/raspberry-pi-getting-started) ([Print version](https://projects.raspberrypi.org/en/projects/raspberry-pi-getting-started/print))

If you already have running Raspberry Pi, please ensure that you have Raspbian Stretch version of the OS, for this:


[Top](#top)
<a name="openssl_configuration"></a>
### OpenSSL Configuration

<a name="configuration_openssl_linux"></a>
#### Raspberry Pi

Before you proceed, please [transfer](http://www.mindsensors.com/blog/how-to/transfer-files-to-raspberry-pi) three of these files ([OPTIGA_Trust_X_InfineonTestServer_EndEntity.pem](https://github.com/Infineon/Assets/raw/master/Tools/OPTIGA_Trust_X_InfineonTestServer_EndEntity.pem), [OPTIGA_Trust_X_InfineonTestServer_EndEntity_Key.pem](https://github.com/Infineon/Assets/raw/master/Tools/OPTIGA_Trust_X_InfineonTestServer_EndEntity_Key.pem), and [OPTIGA_Trust_X_trusted_CAs.pem](https://github.com/Infineon/Assets/raw/master/Tools/OPTIGA_Trust_X_trusted_CAs.pem)) to your Raspberry Pi. You require these files to authenticate the OPTIGA™ Trust X and your Test TLS Server

To run the TLS Server on Raspberry Pi type at the command prompt:

```console
pi@raspberrypi:~ $ cd certs
pi@raspberrypi:~/certs $ ls
OPTIGA_Trust_X_InfineonTestServer_EndEntity_Key.pem                                              
OPTIGA_Trust_X_InfineonTestServer_EndEntity.pem                                              
OPTIGA_Trust_X_trusted_CAs.pem                                           
pi@raspberrypi:~/certs $ openssl s_server -tls1_2 -cipher ECDHE-ECDSA-AES128-CCM8 -accept 50000 \
-cert OPTIGA_Trust_X_InfineonTestServer_EndEntity.pem \
-key OPTIGA_Trust_X_InfineonTestServer_EndEntity_Key.pem \
-CAfile OPTIGA_Trust_X_trusted_CAs.pem \
-Verify 1 -verify_return_error -debug -state
```
* `s_server` Work as a server
* `-tls1_2` Support only TLS 1.2 Security protocol
* `-cipher ECDHE-ECDSA-AES128-CCM8` Support only TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 TLS ciphersuite
* `-accept 50000` Accept incoming connections on port 50000
* `-cert OPTIGA_Trust_X_InfineonTestServer_EndEntity.pem` A Test Server [**Certificate**](https://github.com/Infineon/Assets/raw/master/Tools/OPTIGA_Trust_X_InfineonTestServer_EndEntity.pem)  
* `-key OPTIGA_Trust_X_InfineonTestServer_EndEntity_Key.pem` A [**private key**](https://github.com/Infineon/Assets/raw/master/Tools/OPTIGA_Trust_X_InfineonTestServer_EndEntity_Key.pem) of the Test Server Certificate, which the TLS Server will use for its authentication
* `-CAfile OPTIGA_Trust_X_trusted_CAs.pem` A [**Collection of CAs**](https://github.com/Infineon/Assets/raw/master/Tools/OPTIGA_Trust_X_trusted_CAs.pem), which the server uses to build a chain of trust
* `-Verify 1` Request Client Authentication (Certificate and its verification)
* `-verify_return_error` Abort the command if Client's authentication failed
* `-debug -state` output debug messages

[Top](#top)

<a name="Testing"></a>
## Testing
Below you may find a sample output from both TLS Client and Server sides

<details> 
  <summary> ESP32 serial debug output</summary>

```console
Rebooting...
ets Jun  8 2016 00:22:57

rst:0xc (SW_CPU_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)
configsip: 0, SPIWP:0xee
clk_drv:0x00,q_drv:0x00,d_drv:0x00,cs0_drv:0x00,hd_drv:0x00,wp_drv:0x00
mode:DIO, clock div:2
load:0x3fff0018,len:4
load:0x3fff001c,len:5748
load:0x40078000,len:9032
load:0x40080000,len:6064
0x40080000: _iram_start at C:/Users/Yushev/git/esp30-idf/components/freertos/xtensa_vectors.S:1685

entry 0x40080330
0x40080330: _KernelExceptionVector at ??:?

I (29) boot: ESP-IDF v3.1-126-g5641ff1b4 2nd stage bootloader
I (29) boot: compile time 16:20:51
I (37) boot: Enabling RNG early entropy source...
I (37) boot: SPI Speed      : 40MHz
I (39) boot: SPI Mode       : DIO
I (43) boot: SPI Flash Size : 4MB
I (47) boot: Partition Table:
I (50) boot: ## Label            Usage          Type ST Offset   Length
I (58) boot:  0 nvs              WiFi data        01 02 00009000 00006000
I (65) boot:  1 phy_init         RF data          01 01 0000f000 00001000
I (73) boot:  2 factory          factory app      00 00 00010000 00100000
I (80) boot: End of partition table
I (84) esp_image: segment 0: paddr=0x00010020 vaddr=0x3f400020 size=0x1b058 (110680) map
I (132) esp_image: segment 1: paddr=0x0002b080 vaddr=0x3ffb0000 size=0x039b4 ( 14772) load
I (138) esp_image: segment 2: paddr=0x0002ea3c vaddr=0x3ffb39b4 size=0x00000 (     0) load
I (139) esp_image: segment 3: paddr=0x0002ea44 vaddr=0x40080000 size=0x00400 (  1024) load
0x40080000: _iram_start at C:/Users/Yushev/git/esp30-idf/components/freertos/xtensa_vectors.S:1685

I (148) esp_image: segment 4: paddr=0x0002ee4c vaddr=0x40080400 size=0x011c4 (  4548) load
I (159) esp_image: segment 5: paddr=0x00030018 vaddr=0x400d0018 size=0x81d90 (531856) map
0x400d0018: _stext at ??:?

I (352) esp_image: segment 6: paddr=0x000b1db0 vaddr=0x400815c4 size=0x10b4c ( 68428) load
0x400815c4: esp_dport_access_stall_other_cpu_start at C:/Users/Yushev/git/esp30-idf/components/esp32/dport_access.c:95

I (380) esp_image: segment 7: paddr=0x000c2904 vaddr=0x400c0000 size=0x00000 (     0) load
I (381) esp_image: segment 8: paddr=0x000c290c vaddr=0x50000000 size=0x00000 (     0) load
I (398) boot: Loaded app from partition at offset 0x10000
I (398) boot: Disabling RNG early entropy source...
I (399) cpu_start: Pro cpu up.
I (402) cpu_start: Starting app cpu, entry point is 0x4008108c
0x4008108c: call_start_cpu1 at C:/Users/Yushev/git/esp30-idf/components/esp32/cpu_start.c:231

I (395) cpu_start: App cpu up.
I (413) heap_init: Initializing. RAM available for dynamic allocation:
I (420) heap_init: At 3FFAE6E0 len 00001920 (6 KiB): DRAM
I (426) heap_init: At 3FFB9BE0 len 00026420 (153 KiB): DRAM
I (432) heap_init: At 3FFE0440 len 00003BC0 (14 KiB): D/IRAM
I (439) heap_init: At 3FFE4350 len 0001BCB0 (111 KiB): D/IRAM
I (445) heap_init: At 40092110 len 0000DEF0 (55 KiB): IRAM
I (451) cpu_start: Pro cpu start user code
I (470) cpu_start: Starting scheduler on PRO CPU.
I (0) cpu_start: Starting scheduler on APP CPU.
I (637) trustx_example: Init OPTIGA Trust X
Initialize pal_i2c_init  OK
I (686) trustx_example: Reading OPTIGA Trust X certificate.
I (723) trustx_example: 30 82 01 bc 30 82 01 62 a0 03 02 01 02 02 04 5b
I (724) trustx_example: a2 00 6f 30 0a 06 08 2a 86 48 ce 3d 04 03 02 30
I (727) trustx_example: 72 31 0b 30 09 06 03 55 04 06 13 02 44 45 31 21
I (735) trustx_example: 30 1f 06 03 55 04 0a 0c 18 49 6e 66 69 6e 65 6f
I (742) trustx_example: 6e 20 54 65 63 68 6e 6f 6c 6f 67 69 65 73 20 41
I (750) trustx_example: 47 31 13 30 11 06 03 55 04 0b 0c 0a 4f 50 54 49
I (757) trustx_example: 47 41 28 54 4d 29 31 2b 30 29 06 03 55 04 03 0c
I (764) trustx_example: 22 49 6e 66 69 6e 65 6f 6e 20 4f 50 54 49 47 41
I (772) trustx_example: 28 54 4d 29 20 54 72 75 73 74 20 58 20 43 41 20
I (779) trustx_example: 31 30 31 30 1e 17 0d 31 38 30 35 32 36 30 35 35
I (787) trustx_example: 33 30 30 5a 17 0d 33 38 30 35 32 36 30 35 35 33
I (794) trustx_example: 30 30 5a 30 00 30 59 30 13 06 07 2a 86 48 ce 3d
I (801) trustx_example: 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00 04
I (809) trustx_example: 28 c4 2a 5a 97 f2 a9 48 4b 19 cb bd 0d b6 53 3c
I (816) trustx_example: 59 41 a9 cf ac 6f 34 52 80 36 ff f4 02 a4 9d 48
I (823) trustx_example: d4 5b 7f de 50 77 fc 79 da 73 c0 5a ec 85 98 7c
I (831) trustx_example: 67 0c 33 3f d1 08 7b c6 46 d4 11 94 40 92 56 19
I (838) trustx_example: a3 58 30 56 30 0e 06 03 55 1d 0f 01 01 ff 04 04
I (846) trustx_example: 03 02 00 80 30 0c 06 03 55 1d 13 01 01 ff 04 02
I (853) trustx_example: 30 00 30 15 06 03 55 1d 20 04 0e 30 0c 30 0a 06
I (860) trustx_example: 08 2a 82 14 00 44 01 14 01 30 1f 06 03 55 1d 23
I (868) trustx_example: 04 18 30 16 80 14 ca 05 33 d7 4f c4 7f 09 49 fb
I (875) trustx_example: db 12 25 df d7 97 9d 41 1e 15 30 0a 06 08 2a 86
I (882) trustx_example: 48 ce 3d 04 03 02 03 48 00 30 45 02 21 00 cb 21
I (890) trustx_example: ae 3c cf bf 46 a9 44 85 fa 4c e8 42 86 89 da 59
I (897) trustx_example: f6 28 ea 00 f2 45 78 24 01 33 4f 9a 29 e2 02 20
I (905) trustx_example: 2e 05 d8 e2 db 24 b6 ba 30 7f c5 26 e7 66 7c 55
I (912) trustx_example: 73 86 c3 09 e4 38 2b f2 5f 5a 98 08 97 35 9d e8
I (919) trustx_example: Boosting the OPTIGA Trust X chip
I (956) wifi: wifi driver task: 3ffc2aa8, prio:23, stack:3584, core=0
I (956) wifi: wifi firmware version: b2c9a19
I (957) wifi: config NVS flash: enabled
I (959) wifi: config nano formating: disabled
I (963) system_api: Base MAC address is not set, read default base MAC address from BLK0 of EFUSE
I (972) system_api: Base MAC address is not set, read default base MAC address from BLK0 of EFUSE
I (1016) wifi: Init dynamic tx buffer num: 32
I (1017) wifi: Init data frame dynamic rx buffer num: 32
I (1017) wifi: Init management frame dynamic rx buffer num: 32
I (1021) wifi: Init static rx buffer size: 1600
I (1025) wifi: Init static rx buffer num: 10
I (1028) wifi: Init dynamic rx buffer num: 32
I (1033) trustx_example: Setting WiFi configuration SSID iPhone...
I (1125) phy: phy_version: 4000, b6198fa, Sep  3 2018, 15:11:06, 0, 0
I (1127) wifi: mode : sta (3c:71:bf:88:85:64)
I (1129) trustx_example: Seeding the random number generator
I (1134) trustx_example: Loading the CA root certificate...
I (1148) trustx_example: Loading My certificate...
I (1152) trustx_example: Setting hostname for TLS session...
I (1152) trustx_example: Setting up the SSL/TLS structure...
I (2222) wifi: n:9 0, o:1 0, ap:255 255, sta:9 0, prof:1
I (4215) wifi: state: init -> auth (b0)
I (4221) wifi: state: auth -> assoc (0)
I (4228) wifi: state: assoc -> run (10)
I (6549) wifi: connected with iPhone, channel 9
I (6550) wifi: pm start, type: 1

I (9460) event: sta ip: 192.168.8.103, mask: 255.255.255.0, gw: 192.168.8.1
I (9462) trustx_example: Connected to AP
I (9463) trustx_example: Connecting to 192.168.8.101:50000...
I (9479) trustx_example: Connected.
I (9480) trustx_example: Performing the SSL/TLS handshake...
I (9935) trustx_example: Verifying peer X.509 certificate...
I (9935) trustx_example: Certificate verified.
I (9936) trustx_example: Writing request...
```
</details>

<details> 
  <summary> OpenSSL TLS Server output</summary>

```console
pi@raspberrypi:~/certs $ openssl s_server -tls1_2 -cipher ECDHE-ECDSA-AES128-CCM8 -accept 50000 -cert OPTIGA_Trust_X_InfineonTestServer_EndEntity.pem -key OPTIGA_Trust_X_InfineonTestServer_EndEntity_KeyPair.pem -CAfile OPTIGA_Trust_X_trusted_CAs.pem -Verify 1 -verify_return_error -debug -state
verify depth is 1, must return a certificate
Using default temp DH parameters
ACCEPT
SSL_accept:before SSL initialization
read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 99                                    .....
read from 0x11c22e8 [0x11cc4f0] (153 bytes => 153 (0x99))
0000 - 01 00 00 95 03 03 00 00-00 0f 13 6d dc a5 14 50   ...........m...P
0010 - e3 1a 8c 1b 37 a0 79 a8-45 1a f8 00 b0 ed bf 01   ....7.y.E.......
0020 - bd 67 30 bb 7e 0f 00 00-04 c0 ae 00 ff 01 00 00   .g0.~...........
0030 - 68 00 00 00 30 00 2e 00-00 2b 49 6e 66 69 6e 65   h...0....+Infine
0040 - 6f 6e 20 54 65 73 74 20-53 65 72 76 65 72 20 45   on Test Server E
0050 - 6e 64 20 45 6e 74 69 74-79 20 43 65 72 74 69 66   nd Entity Certif
0060 - 69 63 61 74 65 00 0d 00-16 00 14 06 03 06 01 05   icate...........
0070 - 03 05 01 04 03 04 01 03-03 03 01 02 03 02 01 00   ................
0080 - 0a 00 04 00 02 00 17 00-0b 00 02 01 00 00 16 00   ................
0090 - 00 00 17 00 00 00 23                              ......#
0099 - <SPACES/NULS>
SSL_accept:before SSL initialization
SSL_accept:SSLv3/TLS read client hello
SSL_accept:SSLv3/TLS write server hello
SSL_accept:SSLv3/TLS write certificate
SSL_accept:SSLv3/TLS write key exchange
SSL_accept:SSLv3/TLS write certificate request
write to 0x11c22e8 [0x11d56f8] (1705 bytes => 1705 (0x6A9))
0000 - 16 03 03 00 41 02 00 00-3d 03 03 b4 f2 c1 15 c7   ....A...=.......
0010 - 18 d9 69 bf 0d 68 de 2a-a4 17 dd 1c 3a 5b 45 5e   ..i..h.*....:[E^
0020 - af aa 8a 85 9b 85 cf 03-2f a5 b7 00 c0 ae 00 00   ......../.......
0030 - 15 ff 01 00 01 00 00 0b-00 04 03 00 01 02 00 23   ...............#
0040 - 00 00 00 17 00 00 16 03-03 04 69 0b 00 04 65 00   ..........i...e.
0050 - 04 62 00 02 3e 30 82 02-3a 30 82 01 e0 a0 03 02   .b..>0..:0......
0060 - 01 02 02 04 17 5f ee 8f-30 0a 06 08 2a 86 48 ce   ....._..0...*.H.
0070 - 3d 04 03 02 30 2f 31 2d-30 2b 06 03 55 04 03 0c   =...0/1-0+..U...
0080 - 24 49 6e 66 69 6e 65 6f-6e 20 54 65 73 74 20 53   $Infineon Test S
0090 - 65 72 76 65 72 20 49 6e-74 65 72 6d 65 64 69 61   erver Intermedia
00a0 - 74 65 20 43 41 30 1e 17-0d 31 36 31 30 31 34 30   te CA0...1610140
00b0 - 38 31 33 31 37 5a 17 0d-32 34 31 30 31 32 30 38   81317Z..24101208
00c0 - 31 33 31 37 5a 30 36 31-34 30 32 06 03 55 04 03   1317Z061402..U..
00d0 - 0c 2b 49 6e 66 69 6e 65-6f 6e 20 54 65 73 74 20   .+Infineon Test
00e0 - 53 65 72 76 65 72 20 45-6e 64 20 45 6e 74 69 74   Server End Entit
00f0 - 79 20 43 65 72 74 69 66-69 63 61 74 65 30 59 30   y Certificate0Y0
0100 - 13 06 07 2a 86 48 ce 3d-02 01 06 08 2a 86 48 ce   ...*.H.=....*.H.
0110 - 3d 03 01 07 03 42 00 04-ba 0d fe 24 cc ac f8 cd   =....B.....$....
0120 - 35 25 f3 67 83 18 7b 5a-c2 1a c6 36 49 01 68 38   5%.g..{Z...6I.h8
0130 - 4e a1 7c 3c 0c cf c8 a8-d1 92 96 b8 55 bb 74 26   N.|<........U.t&
0140 - cb c0 66 a8 5c c4 63 13-0a eb b2 d3 f1 44 dd 41   ..f.\.c......D.A
0150 - af 55 16 08 2a 59 ca e4-a3 81 e2 30 81 df 30 09   .U..*Y.....0..0.
0160 - 06 03 55 1d 13 04 02 30-00 30 1d 06 03 55 1d 0e   ..U....0.0...U..
0170 - 04 16 04 14 ff a3 62 68-a0 6f 99 81 7b de 43 ec   ......bh.o..{.C.
0180 - 66 15 33 16 48 cb 23 30-30 81 a2 06 03 55 1d 23   f.3.H.#00....U.#
0190 - 04 81 9a 30 81 97 80 14-d4 3f aa dd 49 bf a4 2b   ...0.....?..I..+
01a0 - cf 7c d5 21 d3 9e 91 37-8f bb e3 09 a1 78 a4 76   .|.!...7.....x.v
01b0 - 30 74 31 0b 30 09 06 03-55 04 06 13 02 44 45 31   0t1.0...U....DE1
01c0 - 21 30 1f 06 03 55 04 0a-0c 18 49 6e 66 69 6e 65   !0...U....Infine
01d0 - 6f 6e 20 54 65 63 68 6e-6f 6c 6f 67 69 65 73 20   on Technologies
01e0 - 41 47 31 1b 30 19 06 03-55 04 0b 0c 12 4f 50 54   AG1.0...U....OPT
01f0 - 49 47 41 28 54 4d 29 20-54 72 75 73 74 20 58 31   IGA(TM) Trust X1
0200 - 25 30 23 06 03 55 04 03-0c 1c 49 6e 66 69 6e 65   %0#..U....Infine
0210 - 6f 6e 20 54 65 73 74 20-53 65 72 76 65 72 20 52   on Test Server R
0220 - 6f 6f 74 20 43 41 82 05-00 d6 d3 16 52 30 0e 06   oot CA......R0..
0230 - 03 55 1d 0f 01 01 ff 04-04 03 02 07 80 30 0a 06   .U...........0..
0240 - 08 2a 86 48 ce 3d 04 03-02 03 48 00 30 45 02 20   .*.H.=....H.0E.
0250 - 0b 9a 86 02 21 44 cd 7d-e5 19 cb 40 85 4e 90 91   ....!D.}...@.N..
0260 - 4c 22 d9 ce 0a 94 d8 95-a8 24 55 43 0e bb 24 9c   L".......$UC..$.
0270 - 02 21 00 f5 91 1a 3d b1-64 06 4e 22 0c f3 32 84   .!....=.d.N"..2.
0280 - c9 92 3f 6f 58 fd fd ee-e9 58 0b fe fc 54 58 8f   ..?oX....X...TX.
0290 - 2e 0b bc 00 02 1e 30 82-02 1a 30 82 01 9f a0 03   ......0...0.....
02a0 - 02 01 02 02 05 00 d6 d3-16 52 30 0a 06 08 2a 86   .........R0...*.
02b0 - 48 ce 3d 04 03 02 30 74-31 0b 30 09 06 03 55 04   H.=...0t1.0...U.
02c0 - 06 13 02 44 45 31 21 30-1f 06 03 55 04 0a 0c 18   ...DE1!0...U....
02d0 - 49 6e 66 69 6e 65 6f 6e-20 54 65 63 68 6e 6f 6c   Infineon Technol
02e0 - 6f 67 69 65 73 20 41 47-31 1b 30 19 06 03 55 04   ogies AG1.0...U.
02f0 - 0b 0c 12 4f 50 54 49 47-41 28 54 4d 29 20 54 72   ...OPTIGA(TM) Tr
0300 - 75 73 74 20 58 31 25 30-23 06 03 55 04 03 0c 1c   ust X1%0#..U....
0310 - 49 6e 66 69 6e 65 6f 6e-20 54 65 73 74 20 53 65   Infineon Test Se
0320 - 72 76 65 72 20 52 6f 6f-74 20 43 41 30 1e 17 0d   rver Root CA0...
0330 - 31 36 31 30 31 34 30 38-31 30 32 30 5a 17 0d 33   161014081020Z..3
0340 - 31 31 30 31 31 30 38 31-30 32 30 5a 30 2f 31 2d   11011081020Z0/1-
0350 - 30 2b 06 03 55 04 03 0c-24 49 6e 66 69 6e 65 6f   0+..U...$Infineo
0360 - 6e 20 54 65 73 74 20 53-65 72 76 65 72 20 49 6e   n Test Server In
0370 - 74 65 72 6d 65 64 69 61-74 65 20 43 41 30 59 30   termediate CA0Y0
0380 - 13 06 07 2a 86 48 ce 3d-02 01 06 08 2a 86 48 ce   ...*.H.=....*.H.
0390 - 3d 03 01 07 03 42 00 04-ee f4 63 2e 96 1c 43 fa   =....B....c...C.
03a0 - ab f8 61 61 9e be 86 0e-f8 12 08 47 30 5b 81 83   ..aa.......G0[..
03b0 - bf 6d 2d 71 92 f4 c9 b6-eb f9 95 18 e1 01 37 d6   .m-q..........7.
03c0 - 60 ce c5 40 cb c8 68 93-81 5a b8 b5 27 21 47 dd   `..@..h..Z..'!G.
03d0 - db 13 56 a9 2a 44 82 48-a3 63 30 61 30 1d 06 03   ..V.*D.H.c0a0...
03e0 - 55 1d 0e 04 16 04 14 d4-3f aa dd 49 bf a4 2b cf   U.......?..I..+.
03f0 - 7c d5 21 d3 9e 91 37 8f-bb e3 09 30 1f 06 03 55   |.!...7....0...U
0400 - 1d 23 04 18 30 16 80 14-91 4a 4b 07 58 b2 c6 4b   .#..0....JK.X..K
0410 - 37 fd 91 62 d8 8a 17 28-aa 94 18 62 30 0f 06 03   7..b...(...b0...
0420 - 55 1d 13 01 01 ff 04 05-30 03 01 01 ff 30 0e 06   U.......0....0..
0430 - 03 55 1d 0f 01 01 ff 04-04 03 02 02 04 30 0a 06   .U...........0..
0440 - 08 2a 86 48 ce 3d 04 03-02 03 69 00 30 66 02 31   .*.H.=....i.0f.1
0450 - 00 ee 82 01 8f 95 12 d3-a2 8b b5 eb 7a bc c7 12   ............z...
0460 - 23 dd 86 56 da 22 23 ad-6e 4b 70 8d 44 a9 21 4e   #..V."#.nKp.D.!N
0470 - 3f 45 24 f6 36 3c 75 d0-2d 44 29 64 c6 54 70 2c   ?E$.6<u.-D)d.Tp,
0480 - 57 02 31 00 fc 57 40 db-83 33 19 42 3f 63 39 10   W.1..W@..3.B?c9.
0490 - f1 22 6c d7 6e a2 79 fd-09 f9 9d 6c 46 4f 78 9e   ."l.n.y....lFOx.
04a0 - 82 08 1f 0b 10 ce 38 73-52 20 71 82 50 91 78 e0   ......8sR q.P.x.
04b0 - 21 ed 5d 70 16 03 03 00-94 0c 00 00 90 03 00 17   !.]p............
04c0 - 41 04 8e 30 a4 51 fd 22-db 71 11 21 53 41 95 e6   A..0.Q.".q.!SA..
04d0 - a6 52 e8 f9 5c 48 1b 23-f2 3b 5e f4 57 99 9f 02   .R..\H.#.;^.W...
04e0 - 3c 77 6e 58 01 8c 05 ac-a4 cf 23 87 74 eb 5d e9   <wnX......#.t.].
04f0 - 38 db fe 92 1f 14 4c 79-cc 1b 83 41 9b 6c d4 c1   8.....Ly...A.l..
0500 - 84 88 06 03 00 47 30 45-02 20 02 cb 5c 55 ab 1e   .....G0E. ..\U..
0510 - fa f0 bb 15 ed 31 77 e6-c9 cc 6d b4 14 ac 2c 14   .....1w...m...,.
0520 - 13 4d 1a 46 b7 46 58 80-89 a4 02 21 00 d3 5e e3   .M.F.FX....!..^.
0530 - 61 ab e9 be 75 64 12 78-bc 9b 13 b3 7f c2 c0 bf   a...ud.x........
0540 - 2e 9a a3 94 04 98 45 bd-54 81 fd 2a 31 16 03 03   ......E.T..*1...
0550 - 01 4e 0d 00 01 4a 03 01-02 40 00 1e 06 01 06 02   .N...J...@......
0560 - 06 03 05 01 05 02 05 03-04 01 04 02 04 03 03 01   ................
0570 - 03 02 03 03 02 01 02 02-02 03 01 24 00 74 30 72   ...........$.t0r
0580 - 31 0b 30 09 06 03 55 04-06 13 02 44 45 31 21 30   1.0...U....DE1!0
0590 - 1f 06 03 55 04 0a 0c 18-49 6e 66 69 6e 65 6f 6e   ...U....Infineon
05a0 - 20 54 65 63 68 6e 6f 6c-6f 67 69 65 73 20 41 47    Technologies AG
05b0 - 31 13 30 11 06 03 55 04-0b 0c 0a 4f 50 54 49 47   1.0...U....OPTIG
05c0 - 41 28 54 4d 29 31 2b 30-29 06 03 55 04 03 0c 22   A(TM)1+0)..U..."
05d0 - 49 6e 66 69 6e 65 6f 6e-20 4f 50 54 49 47 41 28   Infineon OPTIGA(
05e0 - 54 4d 29 20 54 72 75 73-74 20 58 20 43 41 20 31   TM) Trust X CA 1
05f0 - 30 31 00 31 30 2f 31 2d-30 2b 06 03 55 04 03 0c   01.10/1-0+..U...
0600 - 24 49 6e 66 69 6e 65 6f-6e 20 54 65 73 74 20 53   $Infineon Test S
0610 - 65 72 76 65 72 20 49 6e-74 65 72 6d 65 64 69 61   erver Intermedia
0620 - 74 65 20 43 41 00 79 30-77 31 0b 30 09 06 03 55   te CA.y0w1.0...U
0630 - 04 06 13 02 44 45 31 21-30 1f 06 03 55 04 0a 0c   ....DE1!0...U...
0640 - 18 49 6e 66 69 6e 65 6f-6e 20 54 65 63 68 6e 6f   .Infineon Techno
0650 - 6c 6f 67 69 65 73 20 41-47 31 1b 30 19 06 03 55   logies AG1.0...U
0660 - 04 0b 0c 12 4f 50 54 49-47 41 28 54 4d 29 20 44   ....OPTIGA(TM) D
0670 - 65 76 69 63 65 73 31 28-30 26 06 03 55 04 03 0c   evices1(0&..U...
0680 - 1f 49 6e 66 69 6e 65 6f-6e 20 4f 50 54 49 47 41   .Infineon OPTIGA
0690 - 28 54 4d 29 20 45 43 43-20 52 6f 6f 74 20 43 41   (TM) ECC Root CA
06a0 - 16 03 03 00 04 0e                                 ......
06a9 - <SPACES/NULS>
SSL_accept:SSLv3/TLS write server done
read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 16 03 03 01 ca                                    .....
read from 0x11c22e8 [0x11cc4f0] (458 bytes => 458 (0x1CA))
0000 - 0b 00 01 c6 00 01 c3 00-01 c0 30 82 01 bc 30 82   ..........0...0.
0010 - 01 62 a0 03 02 01 02 02-04 5b a2 00 6f 30 0a 06   .b.......[..o0..
0020 - 08 2a 86 48 ce 3d 04 03-02 30 72 31 0b 30 09 06   .*.H.=...0r1.0..
0030 - 03 55 04 06 13 02 44 45-31 21 30 1f 06 03 55 04   .U....DE1!0...U.
0040 - 0a 0c 18 49 6e 66 69 6e-65 6f 6e 20 54 65 63 68   ...Infineon Tech
0050 - 6e 6f 6c 6f 67 69 65 73-20 41 47 31 13 30 11 06   nologies AG1.0..
0060 - 03 55 04 0b 0c 0a 4f 50-54 49 47 41 28 54 4d 29   .U....OPTIGA(TM)
0070 - 31 2b 30 29 06 03 55 04-03 0c 22 49 6e 66 69 6e   1+0)..U..."Infin
0080 - 65 6f 6e 20 4f 50 54 49-47 41 28 54 4d 29 20 54   eon OPTIGA(TM) T
0090 - 72 75 73 74 20 58 20 43-41 20 31 30 31 30 1e 17   rust X CA 1010..
00a0 - 0d 31 38 30 35 32 36 30-35 35 33 30 30 5a 17 0d   .180526055300Z..
00b0 - 33 38 30 35 32 36 30 35-35 33 30 30 5a 30 00 30   380526055300Z0.0
00c0 - 59 30 13 06 07 2a 86 48-ce 3d 02 01 06 08 2a 86   Y0...*.H.=....*.
00d0 - 48 ce 3d 03 01 07 03 42-00 04 28 c4 2a 5a 97 f2   H.=....B..(.*Z..
00e0 - a9 48 4b 19 cb bd 0d b6-53 3c 59 41 a9 cf ac 6f   .HK.....S<YA...o
00f0 - 34 52 80 36 ff f4 02 a4-9d 48 d4 5b 7f de 50 77   4R.6.....H.[..Pw
0100 - fc 79 da 73 c0 5a ec 85-98 7c 67 0c 33 3f d1 08   .y.s.Z...|g.3?..
0110 - 7b c6 46 d4 11 94 40 92-56 19 a3 58 30 56 30 0e   {.F...@.V..X0V0.
0120 - 06 03 55 1d 0f 01 01 ff-04 04 03 02 00 80 30 0c   ..U...........0.
0130 - 06 03 55 1d 13 01 01 ff-04 02 30 00 30 15 06 03   ..U.......0.0...
0140 - 55 1d 20 04 0e 30 0c 30-0a 06 08 2a 82 14 00 44   U. ..0.0...*...D
0150 - 01 14 01 30 1f 06 03 55-1d 23 04 18 30 16 80 14   ...0...U.#..0...
0160 - ca 05 33 d7 4f c4 7f 09-49 fb db 12 25 df d7 97   ..3.O...I...%...
0170 - 9d 41 1e 15 30 0a 06 08-2a 86 48 ce 3d 04 03 02   .A..0...*.H.=...
0180 - 03 48 00 30 45 02 21 00-cb 21 ae 3c cf bf 46 a9   .H.0E.!..!.<..F.
0190 - 44 85 fa 4c e8 42 86 89-da 59 f6 28 ea 00 f2 45   D..L.B...Y.(...E
01a0 - 78 24 01 33 4f 9a 29 e2-02 20 2e 05 d8 e2 db 24   x$.3O.).. .....$
01b0 - b6 ba 30 7f c5 26 e7 66-7c 55 73 86 c3 09 e4 38   ..0..&.f|Us....8
01c0 - 2b f2 5f 5a 98 08 97 35-9d e8                     +._Z...5..
SSL_accept:SSLv3/TLS write server done
depth=2 C = DE, O = Infineon Technologies AG, OU = OPTIGA(TM) Devices, CN = Infineon OPTIGA(TM) ECC Root CA
verify return:1
depth=1 C = DE, O = Infineon Technologies AG, OU = OPTIGA(TM), CN = Infineon OPTIGA(TM) Trust X CA 101
verify return:1
depth=0
verify return:1
read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 46                                    ....F
read from 0x11c22e8 [0x11cc4f0] (70 bytes => 70 (0x46))
0000 - 10 00 00 42 41 04 e0 87-c2 e3 72 f6 40 17 14 36   ...BA.....r.@..6
0010 - a7 7e 91 76 cd 27 7a f0-e1 92 2c f3 9b ec fe 3c   .~.v.'z...,....<
0020 - f9 17 d7 62 18 57 70 db-68 56 20 79 ef 7a 1d 89   ...b.Wp.hV y.z..
0030 - 7d e0 61 cc e9 51 80 15-bf e9 ed 7c 5d 50 e1 55   }.a..Q.....|]P.U
0040 - 44 69 4d d8 59 88                                 DiM.Y.
SSL_accept:SSLv3/TLS read client certificate
read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 4e                                    ....N
read from 0x11c22e8 [0x11cc4f0] (78 bytes => 78 (0x4E))
0000 - 0f 00 00 4a 04 03 00 46-30 44 02 20 01 ea 2d f6   ...J...F0D. ..-.
0010 - c8 98 51 b6 68 6b 83 fb-c9 02 c2 74 fc 99 5e 9f   ..Q.hk.....t..^.
0020 - d4 c5 53 39 4b 76 a1 2e-2b e7 5e 48 02 20 27 be   ..S9Kv..+.^H. '.
0030 - 9f c1 bd 23 88 72 83 bf-c6 ff 0b d4 71 b2 bd be   ...#.r......q...
0040 - ef 73 d3 0b b3 b6 9b 7e-86 70 5a 7c 7b bd         .s.....~.pZ|{.
SSL_accept:SSLv3/TLS read client key exchange
read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
read from 0x11c22e8 [0x11cc4f0] (1 bytes => 1 (0x1))
0000 - 01                                                .
SSL_accept:SSLv3/TLS read certificate verify
read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 16 03 03                                          ...
0005 - <SPACES/NULS>
read from 0x11c22e8 [0x11cc4f0] (32 bytes => 32 (0x20))
0000 - 00 00 00 00 00 00 00 00-f1 7f 30 b8 ae 31 de 44   ..........0..1.D
0010 - 63 2c ff e4 dd 1c 4b 15-a0 b6 e4 31 6d 08 28 7b   c,....K....1m.({
SSL_accept:SSLv3/TLS read change cipher spec
SSL_accept:SSLv3/TLS read finished
SSL_accept:SSLv3/TLS write session ticket
SSL_accept:SSLv3/TLS write change cipher spec
write to 0x11c22e8 [0x11d56f8] (730 bytes => 730 (0x2DA))
0000 - 16 03 03 02 aa 04 00 02-a6 00 00 1c 20 02 a0 25   ............ ..%
0010 - 53 a9 c6 07 6f 42 9f 49-01 80 cf b5 8b 2d e7 fb   S...oB.I.....-..
0020 - c8 11 40 7d 3e 04 7a 40-fe f7 a8 05 17 e0 c6 e5   ..@}>.z@........
0030 - a1 88 6e 47 c4 c6 1a 76-98 ce da f7 50 d6 14 e3   ..nG...v....P...
0040 - 7a 5b 0f 2c 39 0d 44 a9-4e aa 39 8e 7e 85 3d 62   z[.,9.D.N.9.~.=b
0050 - d2 b2 14 eb 51 86 28 0d-bd 99 e9 64 44 e3 2a 2f   ....Q.(....dD.*/
0060 - 1a 7a 3d 2a 34 4e c3 61-f8 85 55 97 71 84 6a b3   .z=*4N.a..U.q.j.
0070 - 93 f5 1b 6d 25 07 6f e0-33 e2 ef 31 33 df 09 e1   ...m%.o.3..13...
0080 - 25 39 8e 11 73 47 32 b1-4c 04 9f c3 37 fb 5e e8   %9..sG2.L...7.^.
0090 - 2a 2e 67 7e c3 17 24 0a-38 cb e4 97 95 62 85 fa   *.g~..$.8....b..
00a0 - c8 26 7f 36 d1 7a 08 b1-7d 25 c2 d8 d9 21 c6 69   .&.6.z..}%...!.i
00b0 - 19 b1 77 98 5b 6e 8e 6c-bc 67 8b 59 61 cb 08 e2   ..w.[n.l.g.Ya...
00c0 - eb bb 98 fa 87 16 22 50-7f 46 6f 94 d7 46 21 32   ......"P.Fo..F!2
00d0 - b5 da ce 06 54 12 d2 99-e8 4c 2a 89 27 96 74 98   ....T....L*.'.t.
00e0 - 79 ea 9b 98 89 b4 4a 03-cd 7b 12 32 d7 ad bf 34   y.....J..{.2...4
00f0 - e8 3c ba 10 9d a0 c9 0d-76 d4 25 7e 5c c4 be b9   .<......v.%~\...
0100 - 41 47 37 b2 cd e5 5b 1d-9d fa a4 b3 cf ae 82 e3   AG7...[.........
0110 - c8 4f 40 94 98 c1 d5 2e-c0 b4 cb 84 aa 97 ab 7e   .O@............~
0120 - 8d 05 72 d3 0f 7c 0e 1d-56 8c b0 8b b0 4f ad 5a   ..r..|..V....O.Z
0130 - 24 d4 aa d0 27 4f 37 95-7a 04 d6 74 f4 e5 55 dd   $...'O7.z..t..U.
0140 - 48 11 36 85 c8 a0 f0 fb-15 80 fc 73 d4 6d df d5   H.6........s.m..
0150 - d0 4b 5e 70 f8 56 48 bb-9c c8 59 36 a7 84 dd 65   .K^p.VH...Y6...e
0160 - b2 15 75 fe 37 38 22 a6-8d de da 62 9b 8e e5 c6   ..u.78"....b....
0170 - 8d c0 3d f0 93 30 91 9b-7d 07 12 76 05 f4 55 aa   ..=..0..}..v..U.
0180 - b1 4a 2e e4 d5 dc 11 6e-ae 02 df 3f 37 bb bf ef   .J.....n...?7...
0190 - 9a 2e c5 45 e2 67 ea 75-fa 22 16 7f ee e8 3b 90   ...E.g.u."....;.
01a0 - be 64 5d 7b b0 f2 d0 6d-55 68 1d a3 bb d4 ca 50   .d]{...mUh.....P
01b0 - e7 22 10 d0 b1 79 3c b0-9f e4 37 51 70 a5 ff 64   ."...y<...7Qp..d
01c0 - 8b 95 fe aa 37 47 8b 06-41 c9 5b a0 a8 4d f6 2c   ....7G..A.[..M.,
01d0 - 4f 9e 85 6a 3f e3 a1 e0-01 f4 3e 54 3f 84 3a df   O..j?.....>T?.:.
01e0 - 13 c4 4c b1 fb 9f 83 e9-eb 8b 1d 17 5c 03 00 de   ..L.........\...
01f0 - 46 5a 35 96 74 b4 6c 8a-ae 6e 1f 0d 93 5a 2b 7c   FZ5.t.l..n...Z+|
0200 - 82 8c 16 af 7a e6 9c 97-93 40 93 df 91 ac a2 e4   ....z....@......
0210 - 9b b3 d8 87 8d c7 67 b8-b2 72 b8 25 5c 53 7e 2f   ......g..r.%\S~/
0220 - 93 23 17 a2 c5 8f 1e 75-ee b5 eb 07 3a f9 e8 53   .#.....u....:..S
0230 - 65 46 b6 04 7a c7 47 d3-52 85 b4 6c 51 02 2e 1e   eF..z.G.R..lQ...
0240 - 0e 0a 46 4c 84 56 5a f5-31 f8 68 a2 8d a4 fc 48   ..FL.VZ.1.h....H
0250 - 3c aa 3f 66 1f 92 a1 52-8c af f6 6e 6b cb df c5   <.?f...R...nk...
0260 - 7a 31 47 a8 cb 99 10 30-8d cd 25 e5 21 99 0f 24   z1G....0..%.!..$
0270 - 5c 84 93 a5 81 3f 38 e7-bd 49 fb 0f aa 06 4e 97   \....?8..I....N.
0280 - b0 d0 76 7b bd e8 a3 3a-eb 69 ba 1a 61 e9 8b 3a   ..v{...:.i..a..:
0290 - 45 c6 09 f3 b6 fb 21 34-43 ca d1 51 04 1e 8b eb   E.....!4C..Q....
02a0 - d9 4e 7b b9 68 48 28 f9-65 3f 7d 48 c8 e3 73 14   .N{.hH(.e?}H..s.
02b0 - 03 03 00 01 01 16 03 03-00 20 00 00 00 00 00 00   ......... ......
02c0 - 00 00 64 9d 71 d3 a5 2b-8d 85 6a a3 19 b6 5d e6   ..d.q..+..j...].
02d0 - 8b d3 3a 04 5d 76 3c 99-33 c4                     ..:.]v<.3.
SSL_accept:SSLv3/TLS write finished
-----BEGIN SSL SESSION PARAMETERS-----
MIICTQIBAQICAwMEAsCuBAAEMOPOTzuHaz6p9/wue/YmTNOojC6fgPUvtHP0z+e3
d7ADONzU3chP30n5KWN6moBc8qEGAgRb2HjIogQCAhwgo4IBwDCCAbwwggFioAMC
AQICBFuiAG8wCgYIKoZIzj0EAwIwcjELMAkGA1UEBhMCREUxITAfBgNVBAoMGElu
ZmluZW9uIFRlY2hub2xvZ2llcyBBRzETMBEGA1UECwwKT1BUSUdBKFRNKTErMCkG
A1UEAwwiSW5maW5lb24gT1BUSUdBKFRNKSBUcnVzdCBYIENBIDEwMTAeFw0xODA1
MjYwNTUzMDBaFw0zODA1MjYwNTUzMDBaMAAwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAAQoxCpal/KpSEsZy70NtlM8WUGpz6xvNFKANv/0AqSdSNRbf95Qd/x52nPA
WuyFmHxnDDM/0Qh7xkbUEZRAklYZo1gwVjAOBgNVHQ8BAf8EBAMCAIAwDAYDVR0T
AQH/BAIwADAVBgNVHSAEDjAMMAoGCCqCFABEARQBMB8GA1UdIwQYMBaAFMoFM9dP
xH8JSfvbEiXf15edQR4VMAoGCCqGSM49BAMCA0gAMEUCIQDLIa48z79GqUSF+kzo
QoaJ2ln2KOoA8kV4JAEzT5op4gIgLgXY4tsktrowf8Um52Z8VXOGwwnkOCvyX1qY
CJc1neikBgQEAQAAAKYtBCtJbmZpbmVvbiBUZXN0IFNlcnZlciBFbmQgRW50aXR5
IENlcnRpZmljYXRlrQMCAQE=
-----END SSL SESSION PARAMETERS-----
Client certificate
-----BEGIN CERTIFICATE-----
MIIBvDCCAWKgAwIBAgIEW6IAbzAKBggqhkjOPQQDAjByMQswCQYDVQQGEwJERTEh
MB8GA1UECgwYSW5maW5lb24gVGVjaG5vbG9naWVzIEFHMRMwEQYDVQQLDApPUFRJ
R0EoVE0pMSswKQYDVQQDDCJJbmZpbmVvbiBPUFRJR0EoVE0pIFRydXN0IFggQ0Eg
MTAxMB4XDTE4MDUyNjA1NTMwMFoXDTM4MDUyNjA1NTMwMFowADBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABCjEKlqX8qlISxnLvQ22UzxZQanPrG80UoA2//QCpJ1I
1Ft/3lB3/Hnac8Ba7IWYfGcMMz/RCHvGRtQRlECSVhmjWDBWMA4GA1UdDwEB/wQE
AwIAgDAMBgNVHRMBAf8EAjAAMBUGA1UdIAQOMAwwCgYIKoIUAEQBFAEwHwYDVR0j
BBgwFoAUygUz10/EfwlJ+9sSJd/Xl51BHhUwCgYIKoZIzj0EAwIDSAAwRQIhAMsh
rjzPv0apRIX6TOhChonaWfYo6gDyRXgkATNPminiAiAuBdji2yS2ujB/xSbnZnxV
c4bDCeQ4K/JfWpgIlzWd6A==
-----END CERTIFICATE-----
subject=
issuer=/C=DE/O=Infineon Technologies AG/OU=OPTIGA(TM)/CN=Infineon OPTIGA(TM) Trust X CA 101
Shared ciphers:ECDHE-ECDSA-AES128-CCM8
Signature Algorithms: ECDSA+SHA512:RSA+SHA512:ECDSA+SHA384:RSA+SHA384:ECDSA+SHA256:RSA+SHA256:ECDSA+SHA224:RSA+SHA224:ECDSA+SHA1:RSA+SHA1
Shared Signature Algorithms: ECDSA+SHA512:RSA+SHA512:ECDSA+SHA384:RSA+SHA384:ECDSA+SHA256:RSA+SHA256:ECDSA+SHA224:RSA+SHA224:ECDSA+SHA1:RSA+SHA1
Peer signing digest: SHA256
Supported Elliptic Curve Point Formats: uncompressed
Supported Elliptic Curves: P-256
Shared Elliptic curves: P-256
CIPHER is ECDHE-ECDSA-AES128-CCM8
Secure Renegotiation IS supported
read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 5e                                    ....^
read from 0x11c22e8 [0x11cc4f0] (94 bytes => 94 (0x5E))
0000 - 00 00 00 00 00 00 00 01-7c 58 24 f6 37 7a fe b8   ........|X$.7z..
0010 - 6d 46 67 7f 4f ce 70 0f-99 43 21 f1 c2 24 da 23   mFg.O.p..C!..$.#
0020 - 64 35 de 32 82 ec a6 0c-96 24 d7 aa 2b 03 c4 e6   d5.2.....$..+...
0030 - 34 e1 c7 51 a6 87 97 60-58 00 23 19 85 65 0b 01   4..Q...`X.#..e..
0040 - 8e 31 af eb 15 8c 71 3b-03 1f 9f b3 2e 8f 3e e5   .1....q;......>.
0050 - 46 0b 35 57 4f 4a af 4a-65 0b 7d 2e dc 63         F.5WOJ.Je.}..c
******Mutual Authentication Succesful. This data is from mbedTLS Client.******read from 0x11c22e8 [0x11cc4eb] (5 bytes => 5 (0x5))
0000 - 15 03 03 00 12                                    .....
read from 0x11c22e8 [0x11cc4f0] (18 bytes => 18 (0x12))
0000 - 00 00 00 00 00 00 00 02-7f 6d 60 5a 7d 27 52 dc   .........m`Z}'R.
0010 - 7c 53                                             |S
SSL3 alert read:warning:close notify
DONE
shutting down SSL
CONNECTION CLOSED
```
</details>

[dave_import]: https://github.com/Infineon/Assets/raw/master/Pictures/optiga_trust_x_getstarted_import.jpg
[dave_import_1]: https://raw.githubusercontent.com/Infineon/Assets/master/Pictures/optiga_trust_x_getstarted_import_1.jpg
[build]: https://raw.githubusercontent.com/Infineon/Assets/master/Pictures/optiga_trust_x_getstarted_build.jpg
[debugsession]: https://raw.githubusercontent.com/Infineon/Assets/master/Pictures/optiga_trust_x_getstarted_debugsession.jpg
[optiga_repo]: https://github.com/Infineon/optiga-trust-x