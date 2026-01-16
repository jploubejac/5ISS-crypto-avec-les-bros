#include <regex.h>
#include <inttypes.h>

#include <signal.h> 
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <errno.h>

#include <unistd.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/bignum.h>
#include <mbedtls/rsa.h>
#include <mbedtls/x509_crt.h>

#define BUFFER_LENGTH 4096 

int main()
{

	mbedtls_entropy_context entropy;
	mbedtls_entropy_init( &entropy );
	
	mbedtls_ctr_drbg_context ctr_drbg;
	mbedtls_ctr_drbg_init(&ctr_drbg);
	mbedtls_ctr_drbg_seed(&ctr_drbg,            // DRGB context structure
			      mbedtls_entropy_func, // Use the default Entropy source extractor function
			      &entropy,             // Entropy context structure
			      NULL,                 // Personalization data, can be NULL
			      0);                   // Length of the Personalization data
				  
    // SENDING CERTIFICATE TO BOB 
        
	int fdchannel_a_c;
	if( (fdchannel_a_c = open("/tmp/unsecured-channel-a-c", O_WRONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-a-c");
		return -1;	
	}
	
	FILE *device_crt_file = fopen("device.crt","r");
	if(device_crt_file == NULL) {
		printf("Error opening file %s, exit\n","device.crt");
		return -1;	
	}

	char msg_to_bob[BUFFER_LENGTH];
	fread(msg_to_bob, 1, BUFFER_LENGTH, device_crt_file);
	fclose(device_crt_file);

	printf("[alice   ] to bob    : %s\n",msg_to_bob);
	write(fdchannel_a_c,  msg_to_bob, sizeof(msg_to_bob));
	
	// RESPONSE FROM BOB
	if( (fdchannel_a_c = open("/tmp/unsecured-channel-c-a", O_RDONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-c-a");
		return -1;	
	}
	char msg_from_bob[BUFFER_LENGTH];
	read(fdchannel_a_c,  msg_from_bob, BUFFER_LENGTH);

	mbedtls_pk_context skey;
	mbedtls_pk_init         (&skey);
	mbedtls_pk_parse_keyfile(&skey, "device-private-key.pem",	 NULL); 
	mbedtls_rsa_set_padding (mbedtls_pk_rsa(skey),MBEDTLS_RSA_PKCS_V21 , MBEDTLS_MD_SHA256);
	
    char message_en_claire_chazal[BUFFER_LENGTH];
	int message_en_claire_chazal_len;
	mbedtls_rsa_rsaes_oaep_decrypt(mbedtls_pk_rsa(skey),
                            mbedtls_ctr_drbg_random,&ctr_drbg, // drbg function to use
                            MBEDTLS_RSA_PRIVATE,               // Private decryption
                            NULL,0,                            // Custom label (none here)
                            &message_en_claire_chazal_len,
                            msg_from_bob,
                            message_en_claire_chazal,
                            BUFFER_LENGTH);
                            
    message_en_claire_chazal[message_en_claire_chazal_len] = '\0';
	printf("[alice   ] from bob  : %s\n",message_en_claire_chazal);
	return 0;
}
