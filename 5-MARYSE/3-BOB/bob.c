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

int verif_certificate(char* certificate_path, char* device_certificate);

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
	
	/** Encryption **/
	int fdchannel_b_c;
	if( (fdchannel_b_c = open("/tmp/unsecured-channel-c-b", O_RDONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-b-c");
		return -1;	
	}
	
	char msg_from_alice[BUFFER_LENGTH];
	read(fdchannel_b_c,  msg_from_alice, BUFFER_LENGTH);
	
	printf("[bob     ] from alice: %s\n", msg_from_alice);
	

	if(!verif_certificate("../../1-CA-CERT/ca.crt", msg_from_alice)) {
		int fdchannel_b_c;
		if( (fdchannel_b_c = open("/tmp/unsecured-channel-b-c", O_WRONLY)) == -1) {
			printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-b-c");
			return -1;	
		}
		mbedtls_x509_crt device_ctr;
		mbedtls_x509_crt_init(&device_ctr);
		mbedtls_x509_crt_parse(&device_ctr, msg_from_alice, strlen(msg_from_alice)+1);
		
		char msg_to_alice[BUFFER_LENGTH] = "WELCOME ALICE";
		char msg_to_alice_enc[BUFFER_LENGTH];
		int msg_to_alice_enc_size = mbedtls_pk_rsa(device_ctr.pk)->len;

		//mbedtls_pk_encrypt(mbedtls_pk_rsa(device_ctr.pk),msg_to_alice, BUFFER_LENGTH,msg_to_alice_enc, &msg_to_alice_enc_size, BUFFER_LENGTH,mbedtls_ctr_drbg_random, &ctr_drbg); 
		
		printf("[bob     ] to alice  : %s\n", msg_to_alice);

		printf("[bob     ] to alice encrypted :\n");//, msg_to_alice_enc);

		mbedtls_rsa_set_padding    (mbedtls_pk_rsa(device_ctr.pk), MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
		
		int res = mbedtls_rsa_rsaes_oaep_encrypt(mbedtls_pk_rsa(device_ctr.pk),
							mbedtls_ctr_drbg_random,&ctr_drbg, // drbg function to use
								MBEDTLS_RSA_PUBLIC,                // Public encryption
								NULL,0,                            // Custom label (none here)
								strlen(msg_to_alice),
								msg_to_alice,
								msg_to_alice_enc
		);
			
								
		for (int i=0;i<msg_to_alice_enc_size;i++) {
			printf("%02x", (unsigned char) msg_to_alice_enc[i]);
		}
		printf("\n");
		
		write(fdchannel_b_c,  msg_to_alice_enc, sizeof(msg_to_alice_enc));
	}else{
		int fdchannel_b_c;
		if( (fdchannel_b_c = open("/tmp/unsecured-channel-b-c", O_WRONLY)) == -1) {
			printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-b-c");
			return -1;	
		}
		char msg_to_alice[BUFFER_LENGTH] = "YOU ARE NOT ALICE";
		printf("[bob     ] to alice  : %s\n", msg_to_alice);
		write(fdchannel_b_c,  msg_to_alice, sizeof(msg_to_alice));	
	}
	
	return 0;
}

int verif_certificate(char* certificate_path, char * device_certificate){
	mbedtls_x509_crt trust_ca,device_ctr,other_trust_ca;
	mbedtls_x509_crt_init(&trust_ca);
	mbedtls_x509_crt_init(&device_ctr);
	mbedtls_x509_crt_parse_file(&trust_ca  ,certificate_path);
	mbedtls_x509_crt_parse(&device_ctr, device_certificate, strlen(device_certificate)+1);
	uint32_t verification_flags;
	if(mbedtls_x509_crt_verify(&device_ctr,
					&trust_ca,
					NULL,
					NULL,
					&verification_flags,
					NULL, NULL ))
	{
		return -1;
	}else{
		return 0;
	}
}
