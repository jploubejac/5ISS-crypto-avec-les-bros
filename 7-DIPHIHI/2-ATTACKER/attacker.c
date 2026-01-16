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

int encrypted_msg(char *msg, char* output_msg, int *output_msg_size, char *p_cert, mbedtls_ctr_drbg_context *p_ctr_drbg);
int decrypted_msg(char *enc_msg, char* output_msg, int *output_msg_size, char *path_to_private_key, mbedtls_ctr_drbg_context *p_ctr_drbg);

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
	
				  
    // ALICE MESSAGE INTERCEPTION
        
	int fdchannel_a_c;
	if( (fdchannel_a_c = open("/tmp/unsecured-channel-a-c", O_RDONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-a-c");
		return -1;	
	}
	
	char msg_from_alice[BUFFER_LENGTH];
	read(fdchannel_a_c,  msg_from_alice, BUFFER_LENGTH);
	
	FILE *device_crt_file = fopen("device.crt","r");
	if(device_crt_file == NULL) {
		printf("Error opening file %s, exit\n","device.crt");
		return -1;	
	}

	int fdchannel_b_c;
	if( (fdchannel_b_c = open("/tmp/unsecured-channel-c-b", O_WRONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-b-c");
		return -1;	
	}
	
	char msg_to_bob[BUFFER_LENGTH];
	fread(msg_to_bob, 1, BUFFER_LENGTH, device_crt_file);
	fclose(device_crt_file);

	printf("[attacker] to bob    : %s\n", msg_to_bob);
	write(fdchannel_b_c ,  msg_to_bob, sizeof(msg_to_bob));

	// BOB MESSAGE INTERCEPTION
	
	if( (fdchannel_b_c = open("/tmp/unsecured-channel-b-c", O_RDONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-b-c");
		return -1;	
	}
	char msg_from_bob[BUFFER_LENGTH];
	read(fdchannel_b_c,  msg_from_bob, BUFFER_LENGTH);
	char message_en_clair_chazal[BUFFER_LENGTH];

	int message_en_clair_chazal_size = 0;
	decrypted_msg(msg_from_bob, message_en_clair_chazal, &message_en_clair_chazal_size, "./device-private-key.pem", &ctr_drbg);
	printf("[attacker   ] from bob  : %s\n", message_en_clair_chazal);
	
	// ALICE RETURN MESSAGE
	
	if( (fdchannel_a_c = open("/tmp/unsecured-channel-c-a", O_WRONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-a-c");
		return -1;	
	}
	
	char message_en_dark[BUFFER_LENGTH];
	int message_en_dark_size = 0;
	encrypted_msg(message_en_clair_chazal, message_en_dark, &message_en_dark_size, msg_from_alice, &ctr_drbg);
	printf("[attacker] to alice  :");
	for (int i=0;i<message_en_dark_size;i++) {
			printf("%02x", (unsigned char) message_en_dark[i]);
		}
		printf("\n");
	//printf("[attacker] to alice  : %s\n",message_en_dark);
	write(fdchannel_a_c,  message_en_dark, sizeof(message_en_dark));
	// fclose(fdchannel_a_c);
	return 0;
}

int encrypted_msg(char *msg, char* output_msg, int *output_msg_size, char *p_cert, mbedtls_ctr_drbg_context *p_ctr_drbg){
	mbedtls_x509_crt device_ctr;
	mbedtls_x509_crt_init(&device_ctr);
	mbedtls_x509_crt_parse(&device_ctr, p_cert, strlen(p_cert)+1);
		
	*output_msg_size = mbedtls_pk_rsa(device_ctr.pk)->len;		

	mbedtls_rsa_set_padding(mbedtls_pk_rsa(device_ctr.pk), MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
	int res = mbedtls_rsa_rsaes_oaep_encrypt(mbedtls_pk_rsa(device_ctr.pk),
							mbedtls_ctr_drbg_random,p_ctr_drbg, // drbg function to use
							MBEDTLS_RSA_PUBLIC,                // Public encryption
							NULL,0,                            // Custom label (none here)
							strlen(msg),
							msg,
							output_msg
		);
	return res;
	
}
int decrypted_msg(char *enc_msg, char* output_msg, int *output_msg_size, char *path_to_private_key, mbedtls_ctr_drbg_context *p_ctr_drbg){
	mbedtls_pk_context skey;
	mbedtls_pk_init         (&skey);
	mbedtls_pk_parse_keyfile(&skey, path_to_private_key,	 NULL); 
	mbedtls_rsa_set_padding (mbedtls_pk_rsa(skey),MBEDTLS_RSA_PKCS_V21 , MBEDTLS_MD_SHA256);
	
	int res = mbedtls_rsa_rsaes_oaep_decrypt(mbedtls_pk_rsa(skey),
                            mbedtls_ctr_drbg_random,p_ctr_drbg, // drbg function to use
                            MBEDTLS_RSA_PRIVATE,               // Private decryption
                            NULL,0,                            // Custom label (none here)
                            output_msg_size,
                            enc_msg,
                            output_msg,
                            BUFFER_LENGTH);
                            
    output_msg[*output_msg_size] = '\0';
	return res;
}
