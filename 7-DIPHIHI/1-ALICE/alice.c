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
#include <mbedtls/dhm.h>

#define BUFFER_LENGTH 4096 

#define GENERATOR   "2"
#define T_P          "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"
#define DH_BUF          256

int verif_certificate(char* certificate_path, char* device_certificate);
int encrypted_msg(char *msg, char* output_msg, int *output_msg_size, char *p_cert, mbedtls_ctr_drbg_context *p_ctr_drbg);
int decrypted_msg(char *enc_msg, char* output_msg, int *output_msg_size, char *path_to_private_key, mbedtls_ctr_drbg_context *p_ctr_drbg);

/* Debug helper */
void dump(const char *title, const unsigned char *buf, int len)
{
    int i;
    printf("%s (%d bytes)\n", title, len);
    for(i = 0; i < len; i++) {
        printf("%02x ", buf[i]);
        if((i+1)%16 == 0) printf("\n");
    }
    printf("\n\n");
}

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
	
	mbedtls_dhm_context alice;
    
    mbedtls_dhm_init(&alice);
        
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

	//Response from bob
	
	int fdchannel_c_a;
	if( (fdchannel_c_a = open("/tmp/unsecured-channel-c-a", O_RDONLY)) == -1) {
		printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-c-a");
		return -1;	
	}

	char bob_crt_msg[BUFFER_LENGTH];
	read(fdchannel_c_a,  bob_crt_msg, BUFFER_LENGTH);
	
	printf("[alice     ] from bob: %s\n", bob_crt_msg);

	if(!verif_certificate("../../1-CA-CERT/ca.crt", bob_crt_msg)) {
		printf("[alice   ]:tout est ok");
		unsigned char dh_pub_A[DH_BUF];

    	mbedtls_dhm_make_public(
			&alice,
			mbedtls_mpi_size(&alice.P),
			dh_pub_A, DH_BUF,
			mbedtls_ctr_drbg_random, &ctr_drbg
    	);

		dump("Alice -> Bob : Pub A: ", dh_pub_A, DH_BUF);

		char msg_to_bob_encryp[DH_BUF];
		int msg_to_bob_encryp_size=0;
		
		encrypted_msg(dh_pub_A, msg_to_bob_encryp, &msg_to_bob_encryp_size, bob_crt_msg, &ctr_drbg);

		printf("[alice   ] to bob  :");
		for (int i=0;i<msg_to_bob_encryp_size;i++) {
			printf("%02x", (unsigned char) msg_to_bob_encryp[i]);
		}
		printf("\n");
		
		write(fdchannel_a_c, msg_to_bob_encryp, msg_to_bob_encryp_size);
		
		char bob_dh_pub_key_encryp[DH_BUF];
		read(fdchannel_c_a,  bob_dh_pub_key_encryp, BUFFER_LENGTH);

		char bob_dh_pub_key[DH_BUF];
		int bob_dh_pub_key_size=0;

		decrypted_msg(bob_dh_pub_key_encryp, bob_dh_pub_key, &bob_dh_pub_key_size, "device-private-key.pem", &ctr_drbg);

		printf("[alice   ] to bob : %s", bob_dh_pub_key);
		/*if( (fdchannel_a_c = open("/tmp/unsecured-channel-c-a", O_RDONLY)) == -1) {
			printf("Error opening pipe %s, exit\n","/tmp/unsecured-channel-c-a");
			return -1;	
		}
		char msg_from_bob[BUFFER_LENGTH];
		read(fdchannel_a_c,  msg_from_bob, BUFFER_LENGTH);

		char message_en_claire_chazal[BUFFER_LENGTH];
		int message_en_claire_chazal_len;
		decrypted_msg(msg_from_bob, message_en_claire_chazal, &message_en_claire_chazal_len, "device-private-key.pem", &ctr_drbg);
		printf("[alice   ] from bob  : %s\n",message_en_claire_chazal);*/
	}else {
		printf("[alice   ]:il y a un pb");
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
