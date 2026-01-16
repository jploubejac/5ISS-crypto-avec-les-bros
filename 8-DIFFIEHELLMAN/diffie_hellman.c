#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <mbedtls/dhm.h>

#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>

#define GENERATOR   "2"
#define T_P          "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"
#define DH_BUF          256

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
/**/
    /* RNG */
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr);
    mbedtls_ctr_drbg_seed(&ctr, mbedtls_entropy_func, &entropy, NULL, 0);



    mbedtls_dhm_context alice, bob;
    // Initialisation des contextes
    mbedtls_dhm_init(&alice);
    mbedtls_dhm_init(&bob);
    
    
    mbedtls_mpi_read_string(&alice.P, 16, T_P);
    mbedtls_mpi_read_string(&alice.G, 10, GENERATOR);

    alice.len = mbedtls_mpi_size(&alice.P);


    mbedtls_mpi_read_string(&bob.P, 16, T_P);
    mbedtls_mpi_read_string(&bob.G, 10, GENERATOR);

    bob.len = mbedtls_mpi_size(&bob.P);


    /* génération clé publique alice */
    unsigned char dh_pub_A[DH_BUF];

    mbedtls_dhm_make_public(
        &alice,
        mbedtls_mpi_size(&alice.P),
        dh_pub_A, DH_BUF,
        mbedtls_ctr_drbg_random, &ctr
    );
    
    dump("Alice -> Bob : Pub A: ", dh_pub_A, DH_BUF);
    

    unsigned char dh_pub_B[DH_BUF];
    mbedtls_dhm_make_public(&bob,
        mbedtls_mpi_size(&bob.P),
        dh_pub_B, DH_BUF,
        mbedtls_ctr_drbg_random, &ctr);

    // Reception bob
    mbedtls_dhm_read_public(&bob, dh_pub_A, DH_BUF);


                          
    unsigned char secret_bob[DH_BUF];
    size_t secret_bob_len;
    mbedtls_dhm_calc_secret(&bob, secret_bob, DH_BUF, &secret_bob_len,
                            mbedtls_ctr_drbg_random, &ctr);

    dump("Secret cote Bob: ", secret_bob, secret_bob_len);


    
    // Reception alice
    dump("Bob -> Alice: Pub B :", dh_pub_B, DH_BUF);
       

    mbedtls_dhm_read_public(&alice, dh_pub_B, DH_BUF);

    unsigned char secret_alice[DH_BUF];
    size_t secret_alice_len;

    // 
    mbedtls_dhm_calc_secret(&alice, secret_alice, DH_BUF, &secret_alice_len,
                            mbedtls_ctr_drbg_random, &ctr);


    dump("Secret cote alice: ", secret_alice, secret_alice_len);

    return 0;
}

