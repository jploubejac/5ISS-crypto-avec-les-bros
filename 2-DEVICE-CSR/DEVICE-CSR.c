#include <regex.h>
#include <inttypes.h>

#include <signal.h> 
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>

#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/bignum.h>
#include <mbedtls/rsa.h>
#include <mbedtls/x509_csr.h>

int main()
{

	/** Initialization of the Entropy context **/

	mbedtls_entropy_context entropy;
	mbedtls_entropy_init( &entropy );

	/** Initialization of the DRBG context **/

	mbedtls_ctr_drbg_context ctr_drbg;
	mbedtls_ctr_drbg_init( &ctr_drbg );
	mbedtls_ctr_drbg_seed(&ctr_drbg,
			      mbedtls_entropy_func,
			      &entropy,
			      NULL,
			      0);

	/** Initialization of the RSA context **/
	
	mbedtls_rsa_context rsa;
	mbedtls_rsa_init(&rsa,
			 MBEDTLS_RSA_PKCS_V21,
			 MBEDTLS_MD_SHA256);

	/** Initialization of the PK context **/
	mbedtls_pk_context pk;
	mbedtls_pk_init (&pk);
	mbedtls_pk_setup( &pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA) );

	/** Generation of RSA parameters **/
	mbedtls_rsa_gen_key(mbedtls_pk_rsa( pk ), 
			    mbedtls_ctr_drbg_random,
			    &ctr_drbg,
			    4096,
			    65537); /** 2^16 +1**/

	/** Initialization of the csr **/
	mbedtls_x509write_csr csr;
	mbedtls_x509write_csr_init( &csr );

	/** Certificate signing request **/

	mbedtls_x509write_csr_set_subject_name(&csr,"CN=My Device, OU=MSIoT Crypto Team, O=MSIoT, L=Toulouse, S=Haute-Garonne, C=FR");
	mbedtls_x509write_csr_set_key(&csr,&pk);
	mbedtls_x509write_csr_set_md_alg( &csr, MBEDTLS_MD_SHA256 );

	/** Generation of csr in PEM format **/
	
	unsigned char csr_str[4096];
	mbedtls_x509write_csr_pem(&csr,csr_str,4096,mbedtls_ctr_drbg_random,&ctr_drbg);
	size_t csr_str_len = strlen((const char*)csr_str);
	FILE* pem_file = fopen( "device.csr", "w" );
	fwrite( csr_str, 1, csr_str_len, pem_file );
	fclose( pem_file );

	/** Copy of the RSA secret key in PEM format **/

	unsigned char skey_str[4096];
	memset(skey_str, 0, 4096);
	mbedtls_pk_write_key_pem(&pk, skey_str, 4096 );
	size_t skey_len = strlen((const char*)skey_str);
	FILE* skey_file = fopen( "device-private-key.pem", "w" );
	fwrite( skey_str, 1, skey_len, skey_file );
	fclose( skey_file );

	/** Copy of the RSA public key in PEM format **/

	unsigned char pkey_str[4096];
	memset(pkey_str, 0, 4096);
	mbedtls_pk_write_pubkey_pem(&pk, pkey_str, 4096 );
	size_t pkey_len = strlen((const char*)pkey_str);
	FILE* pkey_file = fopen( "device-public-key.pem", "w" );
	fwrite( pkey_str, 1, pkey_len, pkey_file );
	fclose( pkey_file );
	/** free **/

	mbedtls_x509write_csr_free( &csr );
	mbedtls_pk_free (&pk);
	mbedtls_rsa_free( &rsa );
	mbedtls_ctr_drbg_free( &ctr_drbg );
	mbedtls_entropy_free( &entropy );
	

	return 0;
}
